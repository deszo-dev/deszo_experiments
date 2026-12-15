use crate::{decide, store};
use anyhow::{Result, ensure};
use kg_core::{Batch, J, json, review, string, validate};
use postgres::{Client, Transaction, error::SqlState};

// Run after measuring the base tables, before any erasure probes. Some D0
// requirements repeat, so check the stored document on duplicate keys too.
pub fn roundtrip<'a>(db: &mut Client, answers: impl Iterator<Item = &'a J>) -> Result<usize> {
    let mut tx = db.transaction()?;
    let mut n = 0;
    for answer in answers {
        tx.execute(
            "INSERT INTO cached(answer) VALUES($1) ON CONFLICT(id) DO NOTHING",
            &[answer],
        )?;
        let cached: J = tx
            .query_one(
                "SELECT answer FROM cached WHERE id=$1",
                &[&string(&answer["id"])],
            )?
            .get(0);
        ensure!(cached == *answer, "cached answer changed");
        n += 1;
    }
    tx.rollback()?;
    ensure!(db.query("SELECT 1 FROM cached LIMIT 1", &[])?.is_empty());
    Ok(n)
}

fn insert(tx: &mut Transaction, table: &str, row: &J) -> Result<()> {
    if table == "cached" {
        tx.execute("INSERT INTO cached(answer) VALUES($1)", &[row])?;
    } else {
        store::insert(tx, table, &json!([row]))?;
    }
    Ok(())
}

fn reader(db: &mut Client, visible: &J, secret: &J) -> Result<J> {
    let mut tx = db.transaction()?;
    tx.batch_execute("SET LOCAL ROLE fixture_reader")?;
    let count: i64 = tx.query_one("SELECT count(*) FROM assertions", &[])?.get(0);
    let mut lookup = |id: &str| -> Result<Option<J>> {
        Ok(tx
            .query_opt("SELECT answer FROM cached WHERE id=$1", &[&id])?
            .map(|r| r.get(0)))
    };
    let public = lookup(string(&visible["id"]))?;
    let private = lookup(string(&secret["id"]))?;
    let unknown = lookup("absent")?;
    Ok(
        json!({"count":count,"public_exact":public.as_ref()==Some(visible),
        "private_returned":private.is_some(),"same_as_absent":private==unknown}),
    )
}

pub fn run(db: &mut Client, input: &J) -> Result<J> {
    let batch: Batch = serde_json::from_value(input["seed"].clone())?;
    validate(&batch)?;
    // The before/after ACL probe needs an unsealed fixture. Compute its
    // reference answers under a temporary seal, then publish the whole K1 once.
    store::stage(db, &batch.tables, 1, None)?;
    let mut probe = db.transaction()?;
    store::seal(&mut probe, &batch.policy, 1)?;
    let first = decide(&mut probe, &batch.queries[0], &batch.policy, true)?;
    let other = decide(&mut probe, &batch.queries[1], &batch.policy, true)?;
    probe.rollback()?;
    let secret = review::private_answer(&batch, &input["hidden"])?;
    store::grant_reader(db, &batch.policy)?;
    let mut tx = db.transaction()?;
    insert(&mut tx, "cached", &first)?;
    insert(&mut tx, "research", &review::research(&first))?;
    tx.commit()?;
    let before = reader(db, &first, &secret)?;
    store::stage(db, &input["hidden"], 1, Some(&batch.policy))?;
    let mut tx = db.transaction()?;
    insert(&mut tx, "cached", &secret)?;
    tx.commit()?;
    let stored: J = db
        .query_one(
            "SELECT answer FROM cached WHERE id=$1",
            &[&string(&secret["id"])],
        )?
        .get(0);
    ensure!(stored == secret);
    let after = reader(db, &first, &secret)?;
    ensure!(first["proof"].as_array().is_some_and(|x| x.len() == 2));
    // Exercise the real RLS path for cached and materialized history, not only the helper.
    for table in [
        "sources",
        "versions",
        "evidence",
        "observations",
        "assertions",
    ] {
        let mut tx = db.transaction()?;
        tx.batch_execute(
            "GRANT SELECT ON research TO fixture_reader;
            CREATE POLICY allow_test ON research FOR SELECT TO fixture_reader USING (true);
            SET LOCAL ROLE fixture_reader",
        )?;
        let visible = |tx: &mut Transaction<'_>| -> Result<(i64, i64)> {
            let r = tx.query_one(
                "SELECT (SELECT count(*) FROM cached),(SELECT count(*) FROM research)",
                &[],
            )?;
            Ok((r.get(0), r.get(1)))
        };
        ensure!(visible(&mut tx)? == (1, 1));
        tx.batch_execute(&format!(
            "RESET ROLE; REVOKE SELECT ON {table} FROM fixture_reader;
                                 SET LOCAL ROLE fixture_reader"
        ))?;
        ensure!(visible(&mut tx)? == (0, 0));
        tx.rollback()?;
    }
    // The same complete decision must survive the actual publication of K2.
    let mut tx = db.transaction()?;
    let mut historical = batch.queries[0].clone();
    historical["subject_id"] = json!("fixture:registered-later");
    historical.as_object_mut().unwrap().remove("id");
    historical["id"] = json!(kg_core::hash(&historical));
    let old = decide(&mut tx, &historical, &batch.policy, true)?;
    ensure!(old["status"] == "UNRESOLVED" && old["fact_reason"] == "IDENTITY");
    store::insert(
        &mut tx,
        "entities",
        &json!([{"id":"fixture:registered-later","kind":"company","at":2}]),
    )?;
    store::seal(&mut tx, &batch.policy, 2)?;
    tx.commit()?;
    ensure!(decide(db, &historical, &batch.policy, true)? == old);
    historical["snapshot"] = json!(2);
    historical.as_object_mut().unwrap().remove("id");
    historical["id"] = json!(kg_core::hash(&historical));
    ensure!(decide(db, &historical, &batch.policy, true)?["status"] == "MISSING");
    let mut reader = db.transaction()?;
    reader.batch_execute("SET LOCAL ROLE fixture_reader")?;
    let write_denied = reader
        .execute("INSERT INTO cached(answer) VALUES($1)", &[&secret])
        .is_err_and(|e| e.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    reader.rollback()?;
    let mut rows = vec![];
    for probe in review::writes(input, &first, &other, &secret)? {
        let mut tx = db.transaction()?;
        tx.execute("INSERT INTO audit VALUES ('probe')", &[])?;
        let table = string(&probe["table"]);
        let row = &probe["row"];
        let reason = match insert(&mut tx, table, row) {
            Ok(()) => "accepted".to_owned(),
            Err(e) => {
                let Some(code) = e.downcast_ref::<postgres::Error>().and_then(|e| e.code()) else {
                    return Err(e);
                };
                ensure!(
                    matches!(
                        code,
                        &SqlState::FOREIGN_KEY_VIOLATION | &SqlState::CHECK_VIOLATION
                    ),
                    "{e:?}"
                );
                code.code().to_owned()
            }
        };
        tx.rollback()?;
        ensure!(
            db.query("SELECT 1 FROM audit WHERE restriction='probe'", &[])?
                .is_empty()
        );
        ensure!(
            db.query(
                &format!("SELECT id FROM {table} WHERE id=$1"),
                &[&string(&row["id"])]
            )?
            .is_empty()
        );
        rows.push(review::record(&probe, reason == "accepted", &reason));
    }
    let count = |r: postgres::Row| r.get::<_, i64>(0);
    ensure!(count(db.query_one("SELECT count(*) FROM cache_sources", &[])?) == 3);
    ensure!(count(db.query_one("SELECT count(*) FROM research_sources", &[])?) == 2);
    let manifest: J = db.query_one("SELECT doc FROM research", &[])?.get(0);
    ensure!(manifest == review::research(&first));
    Ok(
        json!({"writes":rows,"before":before,"after":after,"private_write_denied":write_denied,
            "valid":first,"research":manifest}),
    )
}

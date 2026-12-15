//! Independent KG-07E PostgreSQL checks. Only the caller's disposable PGDATA.
#[allow(dead_code)]
#[path = "../../harness/src/store.rs"]
mod store;
use anyhow::{Result, ensure};
use kg_core::{Batch, J, assess, hash, json, proof, review, search, string, timestamp, validate};
use postgres::{Client, GenericClient, NoTls, error::SqlState};
use std::{
    io::{stdin, stdout},
    sync::{Arc, Barrier},
    thread,
};

const READER: &str = include_str!("../../adapters/postgres/reader.sql");
const ROLES: [&str; 2] = ["reader_a", "reader_b"];
fn install(db: &mut Client, p: &J) -> Result<()> {
    store::grant_reader(db, p)?;
    // Two additional roles in a lab, each using its own literal scope.
    for (role, scope) in ROLES.into_iter().zip(["tenant:a", "tenant:b"]) {
        let template = READER
            .replace("fixture_reader", role)
            .replace("POLICY reader ON", &format!("POLICY {role} ON"))
            .replace("public_fixture", scope)
            .replace("NOLOGIN", "LOGIN");
        db.batch_execute(&template)?;
        db.batch_execute(&format!(
            "ALTER TABLE research ENABLE ROW LEVEL SECURITY;
           GRANT SELECT ON research TO {role};
           CREATE POLICY {role} ON research FOR SELECT TO {role} USING(doc->>'access'='{scope}')"
        ))?;
    }
    Ok(())
}
fn reader(i: usize) -> Result<Client> {
    let role = ROLES[i];
    let mut db = Client::connect(
        &format!("host=127.0.0.1 user={role} dbname=postgres connect_timeout=5"),
        NoTls,
    )?;
    db.batch_execute("SET search_path TO kg01; SET statement_timeout='10s'")?;
    ensure!(db.query_one("SELECT current_user=session_user AND NOT rolsuper AND NOT rolbypassrls FROM pg_roles WHERE rolname=current_user",&[])?.get::<_,bool>(0));
    Ok(db)
}
fn answer(db: &mut impl GenericClient, batch: &Batch, i: usize) -> Result<J> {
    let q = &batch.queries[i];
    let mut p = batch.policy.clone();
    p["access_scope"] = q["access"].clone();
    let s = store::read(db, q, &p, true)?;
    search::finish(assess::evaluate(q, &p, &s, true)?, q, &p, &s.attempts)
}
fn save(db: &mut Client, a: &J) -> Result<()> {
    let mut t = db.transaction()?;
    t.execute("INSERT INTO cached(answer) VALUES($1)", &[a])?;
    store::insert(&mut t, "research", &json!([review::research(a)]))?;
    t.commit()?;
    Ok(())
}
fn access(db: &mut Client, b: &Batch, i: usize, known: &[J]) -> Result<J> {
    let a = answer(db, b, i)?;
    ensure!(a == known[i]);
    let mut policy = b.policy.clone();
    policy["access_scope"] = a["access"].clone();
    let foreign = &known[1 - i];
    ensure!(
        store::read(db, &b.queries[1 - i], &policy, true)
            .err()
            .is_some_and(|e| e.to_string() == "unauthorized scope")
    );
    let hidden = answer(db, b, 1 - i)?;
    ensure!(
        hidden["status"] == "MISSING"
            && hidden["proof"] == json!([])
            && hidden["edges"] == json!([])
    );
    let ids = |v: &J| {
        [
            v["proof"][0]["assertion"].clone(),
            v["proof"][0]["observation"].clone(),
            v["proof"][0]["evidence"].clone(),
            v["proof"][0]["source_version"].clone(),
            v["proof"][0]["source"].clone(),
            v["edges"][0]["id"].clone(),
            v["id"].clone(),
            review::research(v)["id"].clone(),
        ]
    };
    let mut checks = vec![];
    for ((table, own), other) in [
        "assertions",
        "observations",
        "evidence",
        "versions",
        "sources",
        "relations",
        "cached",
        "research",
    ]
    .into_iter()
    .zip(ids(&a))
    .zip(ids(foreign))
    {
        let q = format!("SELECT id FROM {table} WHERE id IN ($1,$2,'absent')");
        let id: String = db.query_one(&q, &[&string(&own), &string(&other)])?.get(0);
        ensure!(id == string(&own));
        checks.push(table);
    }
    ensure!(
        db.query_one(
            "SELECT count(*) FROM assertions WHERE subject='company:C1'",
            &[]
        )?
        .get::<_, i64>(0)
            == 1
    );
    ensure!(
        db.query_one("SELECT answer FROM cached", &[])?
            .get::<_, J>(0)
            == a
    );
    ensure!(
        db.query_one("SELECT doc FROM research", &[])?
            .get::<_, J>(0)
            == review::research(&a)
    );
    for sql in [
        "INSERT INTO cached(answer) VALUES('{}')",
        "INSERT INTO observations(doc) VALUES('{}')",
        "SELECT restriction FROM audit",
    ] {
        ensure!(
            db.batch_execute(sql)
                .is_err_and(|e| e.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE))
        );
    }
    Ok(
        json!({"visible":a["id"],"hidden":hidden["status"],"own_only":checks,"count":1,"denied":["cache_write","observation_write","audit","foreign_scope"]}),
    )
}
fn revoked(db: &mut Client) -> Result<usize> {
    let statements = [
        "SELECT answer FROM cached",
        "SELECT doc FROM research",
        "SELECT count(*) FROM assertions",
        "SELECT doc FROM observations",
        "SELECT doc FROM relations",
        "INSERT INTO observations(doc) VALUES('{}')",
    ];
    for sql in statements {
        ensure!(
            db.batch_execute(sql)
                .is_err_and(|e| e.code() == Some(&SqlState::INSUFFICIENT_PRIVILEGE))
        );
    }
    Ok(statements.len())
}
fn insert(db: &mut Client, pack: &J) -> Result<()> {
    let mut tx = db.transaction()?;
    for table in store::TABLES {
        store::insert(&mut tx, table, &pack[table])?;
    }
    tx.commit()?;
    Ok(())
}
fn counts(db: &mut impl GenericClient, pack: &J) -> Result<Vec<i64>> {
    let mut c = vec![];
    for table in [
        "assertions",
        "sources",
        "versions",
        "evidence",
        "observations",
    ] {
        c.push(
            db.query_one(
                &format!("SELECT count(*) FROM {table} WHERE id=$1"),
                &[&string(&pack[table][0]["id"])],
            )?
            .get(0),
        );
    }
    Ok(c)
}
fn race(db: &mut Client, pack: &J) -> Result<J> {
    ensure!(counts(db, pack)? == [0; 5]);
    let gate = Arc::new(Barrier::new(2));
    let (mut first, mut second) = (store::connect()?, store::connect()?);
    thread::scope(|s| -> Result<()> {
        let a = s.spawn(|| {
            gate.wait();
            insert(&mut first, pack)
        });
        let b = s.spawn(|| {
            gate.wait();
            insert(&mut second, pack)
        });
        a.join().unwrap()?;
        b.join().unwrap()?;
        Ok(())
    })?;
    let raced = counts(db, pack)?;
    ensure!(raced == [1; 5]);
    for _ in 0..10 {
        insert(db, pack)?;
    }
    let mut changed = pack.clone();
    changed["observations"][0]["method"] = json!("changed");
    ensure!(
        insert(db, &changed)
            .is_err_and(|e| e.to_string() == "immutable key collision in observations")
    );
    ensure!(counts(db, pack)? == raced);
    Ok(json!({"parallel_writers":2,"after_race":raced,"repeats":10,"collision_rejected":true}))
}
fn interrupt(db: &mut Client, pack: &J) -> Result<J> {
    let mut writer = store::connect()?;
    let pid: i32 = writer.query_one("SELECT pg_backend_pid()", &[])?.get(0);
    let mut tx = writer.transaction()?;
    for table in ["assertions", "sources", "versions", "evidence"] {
        store::insert(&mut tx, table, &pack[table])?;
    }
    let staged = counts(&mut tx, pack)?;
    ensure!(staged == [1, 1, 1, 1, 0] && counts(db, pack)? == [0; 5]);
    ensure!(
        db.query_one("SELECT pg_terminate_backend($1,3000)", &[&pid])?
            .get::<_, bool>(0)
    );
    ensure!(tx.commit().is_err() && counts(db, pack)? == [0; 5]);
    Ok(json!({"uncommitted":staged,"visible_after_failure":counts(db,pack)?}))
}
fn initial(db: &mut Client, b: &Batch, input: &J) -> Result<J> {
    store::init(db)?;
    store::stage(db, &b.tables, 1, None)?;
    let raced = race(db, &input["race"])?;
    let mut t = db.transaction()?;
    store::seal(&mut t, &b.policy, 1)?;
    t.commit()?;
    install(db, &b.policy)?;
    let mut a = reader(0)?;
    let mut other = reader(1)?;
    let old = [answer(&mut a, b, 0)?, answer(&mut other, b, 1)?];
    for v in &old {
        ensure!(v["status"] == "SATISFIED");
        save(db, v)?;
    }
    let acl = [access(&mut a, b, 0, &old)?, access(&mut other, b, 1, &old)?];
    // An observation may have a source in a different scope from its assertion.
    let mut public = store::connect()?;
    public.batch_execute("SET ROLE fixture_reader")?;
    let mut mixed = vec![];
    for (who, c, i) in [
        ("reader_a", &mut a, 0),
        ("reader_b", &mut other, 1),
        ("fixture_reader", &mut public, 2),
    ] {
        let obs = &input["mixed"]["observations"][i];
        let visible = c.query_opt(
            "SELECT assertion FROM observations WHERE id=$1",
            &[&string(&obs["id"])],
        )?;
        let hidden = c.query_opt(
            "SELECT id FROM assertions WHERE id=$1",
            &[&string(&obs["assertion"])],
        )?;
        ensure!(hidden.is_none());
        let exposed = if let Some(row) = visible {
            ensure!(row.get::<_, String>(0) == string(&obs["assertion"]));
            true
        } else {
            false
        };
        mixed.push(json!({"role":who,"foreign_assertion_visible":false,"foreign_id_visible_via_observation":exposed}));
    }
    let missing = answer(&mut a, b, 2)?;
    ensure!(missing["status"] == "MISSING");
    let interrupted = interrupt(db, &input["crash"])?;
    db.batch_execute("REVOKE ALL ON ALL TABLES IN SCHEMA kg01 FROM reader_a; INSERT INTO audit VALUES ('a-revoked')")?;
    let denied = [revoked(&mut a)?, revoked(&mut reader(0)?)?];
    ensure!(access(&mut other, b, 1, &old)? == acl[1]);
    Ok(
        json!({"answers":old,"acl":acl,"mixed":mixed,"denied":denied,"late_before":missing,"race":raced,"interrupted":interrupted}),
    )
}
fn recover(db: &mut Client, b: &Batch, input: &J) -> Result<J> {
    let denied = revoked(&mut reader(0)?)?;
    let mut other = reader(1)?;
    let old = [answer(db, b, 0)?, answer(&mut other, b, 1)?];
    let active = access(&mut other, b, 1, &old)?;
    for a in &old {
        ensure!(
            db.query_one(
                "SELECT answer FROM cached WHERE id=$1",
                &[&string(&a["id"])]
            )?
            .get::<_, J>(0)
                == *a
        );
        ensure!(
            db.query_one(
                "SELECT doc FROM research WHERE id=$1",
                &[&string(&review::research(a)["id"])]
            )?
            .get::<_, J>(0)
                == review::research(a)
        );
    }
    ensure!(
        db.query_one("SELECT restriction FROM audit", &[])?
            .get::<_, String>(0)
            == "a-revoked"
    );
    let pre = counts(db, &input["crash"])?;
    ensure!(pre == [0; 5] && counts(db, &input["race"])? == [1; 5]);
    ensure!(answer(db, b, 3).is_err_and(|e| e.to_string() == "snapshot unavailable"));
    let mut t = db.transaction()?;
    for name in ["crash", "late"] {
        for table in store::TABLES {
            store::insert(&mut t, table, &input[name][table])?;
        }
    }
    store::seal(&mut t, &b.policy, 2)?;
    t.commit()?;
    insert(db, &input["crash"])?;
    let post = counts(db, &input["crash"])?;
    ensure!(post == [1; 5]);
    let late = [answer(db, b, 2)?, answer(db, b, 3)?];
    let replay = answer(&mut other, b, 5)?;
    let concurrent = answer(&mut other, b, 6)?;
    ensure!(
        late[0]["status"] == "MISSING"
            && late[1]["status"] == "SATISFIED"
            && replay["status"] == "SATISFIED"
            && concurrent["status"] == "SATISFIED"
    );
    ensure!(answer(db, b, 0)? == old[0] && access(&mut other, b, 1, &old)? == active);
    // Negative control. Can a new package be staged under a published K1
    // if the trusted writer omits a second journal insertion?
    let before = answer(db, b, 4)?;
    let journal = |c: &mut Client| -> Result<J> {
        Ok(c.query_one(
            "SELECT jsonb_agg(to_jsonb(j) ORDER BY position) FROM journal j",
            &[],
        )?
        .get(0))
    };
    let positions = journal(db)?;
    let accepted = store::stage(db, &input["backdated"], 1, None).is_ok();
    let after = answer(db, b, 4)?;
    ensure!(positions == journal(db)?);
    Ok(
        json!({"answers":old,"active":active,"denied":denied,"late":late,"replay":replay,"concurrent":concurrent,"before_retry":pre,"after_retry":post,"backdated":{"before":before,"after":after,"accepted":accepted,"journal":positions}}),
    )
}
fn main() -> Result<()> {
    let input: J = serde_json::from_reader(stdin().lock())?;
    let batch: Batch = serde_json::from_value(input["batch"].clone())?;
    validate(&batch)?;
    for name in ["race", "crash", "late", "backdated", "mixed"] {
        validate(&Batch {
            tables: input[name].clone(),
            queries: vec![],
            policy: batch.policy.clone(),
        })?;
    }
    let mut db = store::connect()?;
    let result = match std::env::args().nth(1).as_deref() {
        Some("load") => initial(&mut db, &batch, &input)?,
        Some("recover") => recover(&mut db, &batch, &input)?,
        _ => anyhow::bail!("expected load or recover"),
    };
    serde_json::to_writer(stdout().lock(), &result)?;
    Ok(())
}

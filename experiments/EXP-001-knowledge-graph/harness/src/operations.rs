use crate::{J, decide, hash, json, store, string};
use anyhow::{Result, ensure};
use postgres::{Client, GenericClient};
use std::{
    collections::BTreeSet,
    sync::{Arc, Barrier},
    thread,
};

fn package(tables: &J, subject: &str) -> J {
    let mut data = json!({});
    for name in [
        "assertions",
        "observations",
        "evidence",
        "versions",
        "sources",
    ] {
        data[name] = json!(
            tables[name]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| {
                    let linked = |from: &str, key: &str| {
                        data[from]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|r| r[key] == row["id"])
                    };
                    match name {
                        "assertions" => row["body"]["subject_id"] == subject,
                        "observations" => data["assertions"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|a| a["id"] == row["assertion"]),
                        "evidence" => linked("observations", "evidence"),
                        "versions" => linked("evidence", "version"),
                        _ => linked("versions", "source"),
                    }
                })
                .collect::<Vec<_>>()
        );
    }
    data
}

fn deliver(db: &mut Client, data: &J) -> Result<()> {
    let mut tx = db.transaction()?;
    for name in store::TABLES {
        if data[name].is_array() {
            store::insert(&mut tx, name, &data[name])?;
        }
    }
    tx.commit()?;
    Ok(())
}

fn counts(db: &mut impl GenericClient, subject: &str) -> Result<J> {
    Ok(db
        .query_one(
            "SELECT jsonb_build_array(count(distinct a.id),count(o.id),count(distinct e.id),
         count(distinct v.id),count(distinct v.source))
         FROM assertions a LEFT JOIN observations o ON o.assertion=a.id
         LEFT JOIN evidence e ON o.evidence_id=e.id LEFT JOIN versions v ON v.id=e.version_id
         WHERE a.subject=$1",
            &[&subject],
        )?
        .get(0))
}

fn query(queries: &[J], subject: &str) -> J {
    queries
        .iter()
        .find(|q| q["subject_id"] == subject && q["snapshot"] == 1)
        .unwrap()
        .clone()
}

fn valid_edge(rows: &[J], src: &str, dst: &str, max: usize) -> bool {
    if !(1..=16).contains(&max) {
        return false;
    }
    let mut seen = BTreeSet::new();
    let mut todo = vec![dst];
    while let Some(id) = todo.pop() {
        if id == src {
            return false;
        }
        if seen.insert(id) {
            for r in rows.iter().filter(|r| {
                r["state"] == "approved" && r["kind"] == "subclass_of" && r["src"] == id
            }) {
                todo.push(string(&r["dst"]));
            }
        }
    }
    true
}

pub fn ingest(db: &mut Client, tables: &J, p: &J, queries: &[J]) -> Result<J> {
    let mut results = json!({});
    let mut initial = tables.clone();
    let relations = tables["relations"].as_array().unwrap();
    let max = p["max_hierarchy_edges"].as_u64().unwrap() as usize;
    for r in relations.iter().filter(|r| r["kind"] == "subclass_of") {
        ensure!(valid_edge(
            relations,
            string(&r["src"]),
            string(&r["dst"]),
            max
        ));
    }
    ensure!(!valid_edge(
        relations,
        "class:enterprise_software",
        "class:ERP",
        max
    ));
    ensure!(!valid_edge(relations, "class:ERP", "class:root", 0));
    results["REJECT_RULE"] = json!({"rejected":["cycle","unbounded"]});
    // Withhold complete packages for the replay, crash and race probes.
    let single = package(tables, "company:C100");
    let crash = package(tables, "company:C104");
    let mut race = package(tables, "company:C105");
    let mut upgrade = package(tables, "company:C79");
    upgrade["predicates"] = json!(
        tables["predicates"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["version"] == 2)
            .collect::<Vec<_>>()
    );
    for pack in [&single, &crash, &race, &upgrade] {
        for (name, rows) in pack.as_object().unwrap() {
            initial[name]
                .as_array_mut()
                .unwrap()
                .retain(|r| !rows.as_array().unwrap().contains(r));
        }
    }
    // The committing transaction publishes K1 only once all staged packages are present.
    store::stage(db, &initial, 1, None)?;
    let mut probe = db.transaction()?;
    store::seal(&mut probe, p, 1)?;
    let q = query(queries, "company:C1");
    let old = decide(&mut probe, &q, p, true)?;
    probe.rollback()?;
    deliver(db, &upgrade)?;
    let mut new = q.clone();
    new["predicate_version"] = json!(2);
    new.as_object_mut().unwrap().remove("id");
    new["id"] = json!(hash(&new));
    let mut probe = db.transaction()?;
    store::seal(&mut probe, p, 1)?;
    ensure!(
        decide(&mut probe, &new, p, true)?["status"] == "MISSING"
            && decide(&mut probe, &q, p, true)? == old
    );
    probe.rollback()?;
    results["VERSIONED"] = json!({"old":old["id"],"new":"MISSING"});
    ensure!(counts(db, "company:C100")? == json!([0, 0, 0, 0, 0]));
    for _ in 0..100 {
        deliver(db, &single)?;
    }
    let one = json!([1, 1, 1, 1, 1]);
    ensure!(counts(db, "company:C100")? == one);
    let mut collision = single.clone();
    collision["observations"][0]["method"] = json!("different");
    ensure!(deliver(db, &collision).is_err());
    results["IDEMPOTENT"] = json!({"imports":100,"delta":one,"collision_rejected":true});
    for (subject, reason, expected) in [
        ("company:C101", "NEW_EVIDENCE", json!([1, 2, 2, 2, 2])),
        ("company:C102", "DISTINCT_KEYS", json!([4, 4, 4, 4, 4])),
        ("company:C103", "NEW_VERSION", json!([1, 2, 2, 2, 1])),
    ] {
        let actual = counts(db, subject)?;
        ensure!(actual == expected, "{reason}: {actual}");
        results[reason] = actual;
    }
    // Kill only this disposable connection, with the entire package still uncommitted.
    let mut writer = store::connect()?;
    let pid: i32 = writer.query_one("SELECT pg_backend_pid()", &[])?.get(0);
    let mut tx = writer.transaction()?;
    for name in store::TABLES {
        if crash[name].is_array() {
            store::insert(&mut tx, name, &crash[name])?;
        }
    }
    ensure!(counts(&mut tx, "company:C104")? == one);
    ensure!(
        db.query_one("SELECT pg_terminate_backend($1,3000)", &[&pid])?
            .get::<_, bool>(0)
    );
    ensure!(tx.commit().is_err());
    ensure!(counts(db, "company:C104")? == json!([0, 0, 0, 0, 0]));
    deliver(db, &crash)?;
    ensure!(counts(db, "company:C104")? == one);
    results["ATOMIC_REPLAY"] = json!({"before":0,"after":one});
    let extra = race["observations"].as_array_mut().unwrap().pop().unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let mut peers = Vec::new();
    for _ in 0..2 {
        let mut connection = store::connect()?;
        let (b, docs) = (barrier.clone(), race.clone());
        peers.push(thread::spawn(move || {
            b.wait();
            deliver(&mut connection, &docs)
        }));
    }
    for peer in peers {
        peer.join().unwrap()?;
    }
    ensure!(counts(db, "company:C105")? == one);
    deliver(db, &json!({"observations":[extra]}))?;
    let after = counts(db, "company:C105")?;
    ensure!(after == json!([1, 2, 1, 1, 1]));
    results["CONCURRENT_REPLAY"] = json!({"after_race":one,"after_check":after});
    store::stage(db, tables, 1, Some(p))?;
    Ok(results)
}

fn archive(db: &mut Client, queries: &[J], p: &J, out: &mut J) -> Result<()> {
    let mut ids = Vec::new();
    let mut previous = None;
    for (operator, threshold) in [(">", 10i32), (">=", 11i32)] {
        let program = format!("growth {operator} {threshold}");
        let candidates: Vec<String> = db
            .query(
                &format!(
                    "SELECT id FROM archive WHERE doc->>'snapshot'='archive@1'
                    AND (doc->>'growth')::int {operator} $1 ORDER BY id"
                ),
                &[&threshold],
            )?
            .iter()
            .map(|r| r.get(0))
            .collect();
        ensure!(candidates == ["company:C1"]);
        let q = query(queries, &candidates[0]);
        let answer = decide(db, &q, p, true)?;
        ensure!(answer["status"] == "SATISFIED" && answer["proof"].as_array().unwrap().len() == 1);
        out["ARCHIVE_JOIN"] = json!({"candidates":candidates,"archive":"archive@1","snapshot":"K1",
                                         "proof":answer["proof"],"assessment":answer["id"]});
        let mut manifest = json!({"program":hash(&json!(program)),"input":q["id"],"candidates":candidates,
             "archive":"archive@1","snapshot":"K1","as_of":q["as_of"],"access":q["access"],
             "policy":p["revision"],"ontology":p["ontology"],"rules":p["ruleset"],
             "adapter":"postgres@1","result":answer["id"],"facts":answer["proof"]});
        manifest["id"] = json!(hash(&manifest));
        ids.push(manifest["id"].clone());
        let mut tx = db.transaction()?;
        store::insert(&mut tx, "research", &json!([manifest]))?;
        tx.commit()?;
        if let Some(old) = &previous {
            let stored: J = db
                .query_one("SELECT doc FROM research WHERE id=$1", &[&string(&ids[0])])?
                .get(0);
            ensure!(
                &stored == old
                    && stored["facts"] == manifest["facts"]
                    && stored["program"] != manifest["program"]
            );
        }
        previous = Some(manifest);
    }
    ensure!(ids[0] != ids[1]);
    out["NEW_RESEARCH"] =
        json!({"manifests":ids,"shared_result":out["ARCHIVE_JOIN"]["assessment"]});
    Ok(())
}

fn access(db: &mut Client, queries: &[J], p: &J, out: &mut J) -> Result<()> {
    for subject in ["company:C16", "company:C17", "company:C87"] {
        let q = query(queries, subject);
        for arm in [false, true] {
            let original = decide(db, &q, p, arm)?;
            let mut tx = db.transaction()?;
            tx.batch_execute(
                "DELETE FROM sources WHERE doc->>'access'='tenant:other';
                 DELETE FROM assertions WHERE doc#>>'{body,access_scope}'='tenant:other';
                 DELETE FROM relations WHERE doc->>'access'='tenant:other'",
            )?;
            ensure!(
                decide(&mut tx, &q, p, arm)? == original,
                "private input changed response"
            );
            tx.rollback()?;
        }
    }
    let q = query(queries, "company:C1");
    let warm = decide(db, &q, p, true)?;
    let source = string(&warm["proof"][0]["source"]);
    db.execute("INSERT INTO cached(answer) VALUES($1)", &[&warm])?;
    db.batch_execute(
        "CREATE ROLE fixture_reader NOLOGIN;
        GRANT USAGE ON SCHEMA kg01 TO fixture_reader;
        GRANT SELECT ON ALL TABLES IN SCHEMA kg01 TO fixture_reader;
        REVOKE SELECT ON audit FROM fixture_reader;
        GRANT INSERT ON observations TO fixture_reader",
    )?;
    let mut reader = store::connect()?;
    reader.batch_execute("SET ROLE fixture_reader")?;
    ensure!(decide(&mut reader, &q, p, true)? == warm);
    ensure!(
        reader
            .query_one("SELECT answer FROM cached", &[])?
            .get::<_, J>(0)
            == warm
    );
    db.batch_execute(
        "REVOKE ALL ON ALL TABLES IN SCHEMA kg01 FROM fixture_reader;
                      INSERT INTO audit VALUES ('revoked')",
    )?;
    for sql in [
        "SELECT answer FROM cached",
        "SELECT count(*) FROM assertions",
        "SELECT doc FROM observations",
        "INSERT INTO observations(doc) VALUES('{}')",
        "SELECT restriction FROM audit",
    ] {
        let error = reader.batch_execute(sql).unwrap_err();
        ensure!(error.code() == Some(&postgres::error::SqlState::INSUFFICIENT_PRIVILEGE));
    }
    ensure!(decide(&mut reader, &q, p, true).is_err());
    out["REVOKED"] =
        json!({"denied":["proof","cache","counts","write","audit"],"acl_equivalence_checks":6});
    let mut tx = db.transaction()?;
    ensure!(tx.execute("DELETE FROM sources WHERE id=$1", &[&source])? == 1);
    tx.execute(
        "DELETE FROM assertions WHERE id=$1 AND NOT EXISTS
       (SELECT FROM observations WHERE assertion=$1)",
        &[&string(&warm["proof"][0]["assertion"])],
    )?;
    ensure!(tx.query("SELECT id FROM research", &[])?.is_empty());
    tx.batch_execute("INSERT INTO audit VALUES ('erased')")?;
    tx.commit()?;
    ensure!(db.query("SELECT * FROM cached", &[])?.is_empty());
    ensure!(db.query("SELECT * FROM audit", &[])?.len() == 2);
    ensure!(counts(db, "company:C1")? == json!([0, 0, 0, 0, 0]));
    let mut reopened = store::connect()?;
    for arm in [false, true] {
        let answer = decide(&mut reopened, &q, p, arm)?;
        ensure!(answer["status"] == "MISSING" && answer["proof"] == json!([]));
    }
    out["ERASED"] = json!({"reopened":"MISSING","cached":0,"proofs":0,"audited":true});
    Ok(())
}

pub fn verify(db: &mut Client, queries: &[J], p: &J, out: &mut J) -> Result<()> {
    let path = db
        .query_one(
            "SELECT ARRAY[a.id,b.id] FROM assertions a
       JOIN assertions b ON b.subject=a.doc#>>'{body,object,id}'
       WHERE a.subject='company:C110' AND b.doc#>>'{body,object,id}'='company:C112'
         AND a.predicate='supplies@1' AND b.predicate=a.predicate AND NOT EXISTS
         (SELECT FROM assertions WHERE subject=a.subject AND predicate=a.predicate
          AND doc#>>'{body,object,id}'='company:C112')",
            &[],
        )?
        .get::<_, Vec<String>>(0);
    ensure!(path.len() == 2);
    out["PATH_ONLY"] = json!({"path":path,"direct":false});
    archive(db, queries, p, out)?;
    access(db, queries, p, out)
}

// Separate corpus. Each probe commits the erasure in its own pair of sources.
// The other pairs are controls for accidental invalidation of unrelated results.
pub fn erasure_probes(db: &mut Client, queries: &[J], answers: &[J], p: &J) -> Result<Vec<J>> {
    let mut pairs = Vec::new();
    for (q, row) in queries
        .iter()
        .zip(answers)
        .filter(|(q, _)| q["minimum"] == 2)
    {
        let arm = if pairs.len() < 2 { "B0" } else { "B1" };
        let answer = &row[arm];
        ensure!(answer["status"] == "SATISFIED" && answer["proof"].as_array().unwrap().len() == 2);
        let manifest = json!({"id":hash(&q["id"]),"result":answer["id"],"facts":answer["proof"]});
        let mut tx = db.transaction()?;
        tx.execute("INSERT INTO cached(answer) VALUES($1)", &[answer])?;
        store::insert(&mut tx, "research", &json!([manifest]))?;
        tx.commit()?;
        pairs.push((q, arm, answer, manifest));
    }
    ensure!(pairs.len() == 4);
    let mut report = vec![];
    for (i, (q, arm, answer, manifest)) in pairs.into_iter().enumerate() {
        let removed = &answer["proof"][i % 2];
        let survivor = &answer["proof"][1 - i % 2];
        let source = string(&removed["source"]);
        let mut tx = db.transaction()?;
        for sql in [
            "SELECT source FROM cache_sources WHERE source=$1",
            "SELECT source FROM research_sources WHERE source=$1",
        ] {
            for link in [removed, survivor] {
                tx.query_one(sql, &[&string(&link["source"])])?;
            }
        }
        ensure!(tx.execute("DELETE FROM sources WHERE id=$1", &[&source])? == 1);
        tx.batch_execute("INSERT INTO audit VALUES ('erased')")?;
        tx.commit()?;
        let mut fresh = store::connect()?;
        ensure!(counts(&mut fresh, string(&q["subject_id"]))? == json!([1, 1, 1, 1, 1]));
        for table in ["cached", "research", "cache_sources", "research_sources"] {
            let count: i64 = fresh
                .query_one(&format!("SELECT count(*) FROM {table}"), &[])?
                .get(0);
            let factor = if table.ends_with("_sources") { 2 } else { 1 };
            ensure!(
                count == (3 - i) as i64 * factor,
                "wrong invalidation in {table}"
            );
        }
        ensure!(
            fresh
                .query("SELECT FROM cached WHERE id=$1", &[&string(&answer["id"])])?
                .is_empty()
        );
        ensure!(
            fresh
                .query(
                    "SELECT FROM research WHERE id=$1",
                    &[&string(&manifest["id"])]
                )?
                .is_empty()
        );
        // Replaying a derived document cannot restore a deleted link.
        for (sql, doc) in [
            ("INSERT INTO cached(answer) VALUES($1)", answer),
            ("INSERT INTO research(doc) VALUES($1)", &manifest),
        ] {
            let error = fresh.execute(sql, &[doc]).unwrap_err();
            ensure!(error.code() == Some(&postgres::error::SqlState::FOREIGN_KEY_VIOLATION));
        }
        let rebuilt = decide(&mut fresh, q, p, arm == "B1")?;
        ensure!(
            rebuilt["status"] == "INSUFFICIENT_EVIDENCE"
                && rebuilt["need_search"] == true
                && rebuilt["proof"] == json!([])
        );
        let mut single = q.clone();
        single["minimum"] = json!(1);
        single.as_object_mut().unwrap().remove("id");
        single["id"] = json!(hash(&single));
        let reduced = decide(&mut fresh, &single, p, arm == "B1")?;
        ensure!(reduced["proof"] == json!([survivor]));
        // Exercise a real rematerialization, then remove only the probe row via rollback.
        let mut rebuild = fresh.transaction()?;
        rebuild.execute("INSERT INTO cached(answer) VALUES($1)", &[&reduced])?;
        let materialized: J = rebuild
            .query_one(
                "SELECT answer FROM cached WHERE id=$1",
                &[&string(&reduced["id"])],
            )?
            .get(0);
        ensure!(materialized["proof"] == json!([survivor]));
        rebuild.rollback()?;
        report.push(json!({"arm":arm,"deleted_index":i%2,"requirement":q["id"],
            "remaining_sources":1,"replayed_stale":0,"reopened":rebuilt["status"],
            "survivor":survivor["source"],"stale_cache":0,"stale_research":0}));
    }
    Ok(report)
}

mod assess;
mod operations;
mod proof;
mod search;
mod store;
#[cfg(test)]
mod tests;

use anyhow::{Result, ensure};
use chrono::DateTime;
use postgres::{Client, GenericClient, error::SqlState};
use serde::Deserialize;
use serde_json::{Value as J, json};
use sha2::{Digest, Sha256};
use std::io::{stdin, stdout};
use unicode_normalization::UnicodeNormalization;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    tables: J,
    queries: Vec<J>,
    policy: J,
}

fn string(v: &J) -> &str {
    v.as_str().expect("D0 schema string")
}
fn timestamp(v: &J) -> Result<i64> {
    Ok(DateTime::parse_from_rfc3339(string(v))?.timestamp())
}
fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn canonical(v: &J) -> String {
    v.to_string().nfc().collect()
}
fn hash(v: &J) -> String {
    sha(canonical(v).as_bytes())
}

fn validate(batch: &Batch) -> Result<()> {
    let p = &batch.policy;
    ensure!(p["revision"] == "0.1.0" && p["ruleset"] == "R@2");
    for a in batch.tables["assertions"].as_array().unwrap() {
        let body = &a["body"];
        let key = format!("{}\0{}", string(&p["assertion_namespace"]), canonical(body));
        ensure!(sha(key.as_bytes()) == a["id"], "assertion key mismatch");
    }
    for o in batch.tables["observations"].as_array().unwrap() {
        ensure!(
            hash(&json!(["D0", o["check_id"], o["assertion"], o["evidence"]])) == o["id"],
            "observation key mismatch"
        );
    }
    for q in &batch.queries {
        let mut key = q.clone();
        key.as_object_mut().unwrap().remove("id");
        ensure!(hash(&key) == q["id"], "requirement key mismatch");
    }
    Ok(())
}

fn decide(db: &mut impl GenericClient, q: &J, p: &J, semantic: bool) -> Result<J> {
    let s = store::read(db, q, p, semantic)?;
    let d = assess::evaluate(q, p, &s, semantic)?;
    search::finish(d, q, p, &s.attempts)
}

fn run_query(db: &mut Client, q: &J, p: &J, semantic: bool) -> Result<J> {
    let mut tx = db
        .build_transaction()
        .isolation_level(postgres::IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()?;
    if let Some(ms) = q["timeout_ms"].as_u64() {
        // Deliberately stall an obligatory local read. Never translate other SQL errors into a miss.
        tx.batch_execute(&format!("SET LOCAL statement_timeout='{ms}ms'"))?;
        if let Err(e) = tx.query_one("SELECT pg_sleep(0.05),count(*) FROM journal", &[]) {
            if e.code() != Some(&SqlState::QUERY_CANCELED) {
                return Err(e.into());
            }
            tx.rollback()?;
            return search::finish(assess::Decision::truncated(), q, p, &[]);
        }
    }
    let answer = decide(&mut tx, q, p, semantic)?;
    tx.commit()?;
    Ok(answer)
}

fn main() -> Result<()> {
    let mode = std::env::args().nth(1).unwrap_or_default();
    ensure!(
        matches!(mode.as_str(), "verify" | "assess" | "adversarial"),
        "usage: kg-exp (verify|assess|adversarial) < input.json"
    );
    let batch: Batch = serde_json::from_reader(stdin().lock())?;
    validate(&batch)?;
    let p = &batch.policy;
    let mut db = store::connect()?;
    store::init(&mut db)?;
    if mode != "verify" {
        for k in [1, 2] {
            store::stage(&mut db, &batch.tables, k, Some(p))?;
        }
        let mut answers = Vec::new();
        for q in &batch.queries {
            answers.push(
                json!({"B0":run_query(&mut db,q,p,false)?,"B1":run_query(&mut db,q,p,true)?}),
            );
        }
        if mode == "adversarial" {
            let erasures = operations::erasure_probes(&mut db, &batch.queries, &answers, p)?;
            serde_json::to_writer(
                stdout().lock(),
                &json!({"answers":answers,"erasures":erasures}),
            )?;
        } else {
            serde_json::to_writer(stdout().lock(), &answers)?;
        }
        return Ok(());
    }
    let mut operations = operations::ingest(&mut db, &batch.tables, p, &batch.queries)?;
    // Compare the complete K1 results twice, before and after committing K2.
    let mut before = Vec::new();
    for q in &batch.queries {
        if q["snapshot"] == 1 {
            before.push(Some([
                run_query(&mut db, q, p, false)?,
                run_query(&mut db, q, p, true)?,
            ]));
        } else {
            before.push(None);
        }
    }
    store::stage(&mut db, &batch.tables, 2, Some(p))?;
    let roundtrip = store::roundtrip(&mut db, &batch.tables)?;
    db.batch_execute("ANALYZE")?;
    let mut results = json!({"B0":[],"B1":[]});
    for (q, old) in batch.queries.iter().zip(&before) {
        for (ix, name) in ["B0", "B1"].iter().enumerate() {
            let a = run_query(&mut db, q, p, ix == 1)?;
            if let Some(pair) = old {
                ensure!(a == pair[ix], "K1 replay mismatch {}", q["id"]);
            }
            results[*name].as_array_mut().unwrap().push(a);
        }
    }
    let replay = before.iter().flatten().count();
    let diagnostics = store::diagnostics(&mut db)?;
    operations::verify(&mut db, &batch.queries, p, &mut operations)?;
    serde_json::to_writer(
        stdout().lock(),
        &json!({"answers":results,"operations":operations,"roundtrip":roundtrip,
         "replayed_per_arm":replay,"diagnostics":diagnostics}),
    )?;
    Ok(())
}

mod operations;
mod pg_review;
#[path = "../../adapters/property/mod.rs"]
mod property;
mod replay;
mod store;
use anyhow::{Result, ensure};
use kg_core::{Batch, J, assess, hash, json, proof, search, string, timestamp, validate};
use postgres::{Client, GenericClient, error::SqlState};
use std::io::{stdin, stdout};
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
    if mode == "replay" {
        return replay::run();
    }
    if mode == "grouped" {
        return property::grouped::run();
    }
    if mode == "bench" {
        return property::bench::run();
    }
    if mode == "property" {
        let result = property::run(serde_json::from_reader(stdin().lock())?)?;
        serde_json::to_writer(stdout().lock(), &result)?;
        return Ok(());
    }
    if mode == "integrity" {
        let mut db = store::connect()?;
        store::init(&mut db)?;
        let result = pg_review::run(&mut db, &serde_json::from_reader(stdin().lock())?)?;
        serde_json::to_writer(stdout().lock(), &result)?;
        return Ok(());
    }
    ensure!(
        matches!(
            mode.as_str(),
            "verify" | "assess" | "adversarial" | "history"
        ),
        "usage: kg-exp (verify|assess|adversarial|history|integrity) < input.json"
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
        if mode == "assess" {
            serde_json::to_writer(stdout().lock(), &answers)?;
        } else {
            let checked = pg_review::roundtrip(&mut db, answers.iter().map(|a| &a["B1"]))?;
            let mut doc = json!({"answers":answers, "cache_roundtrips":checked});
            if mode == "adversarial" {
                doc["erasures"] = json!(operations::erasure_probes(
                    &mut db,
                    &batch.queries,
                    &answers,
                    p
                )?);
            }
            serde_json::to_writer(stdout().lock(), &doc)?;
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
    let checked = pg_review::roundtrip(&mut db, results["B1"].as_array().unwrap().iter())?;
    operations::verify(&mut db, &batch.queries, p, &mut operations)?;
    serde_json::to_writer(
        stdout().lock(),
        &json!({"answers":results,"operations":operations,"roundtrip":roundtrip,"cache_roundtrips":checked,
         "replayed_per_arm":replay,"diagnostics":diagnostics}),
    )?;
    Ok(())
}

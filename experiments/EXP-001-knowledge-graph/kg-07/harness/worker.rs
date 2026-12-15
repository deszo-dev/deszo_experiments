//! Built as an isolated binary with the existing kg_core and the PostgreSQL store.
#[allow(dead_code)]
mod store;
use anyhow::{Context, Result, ensure};
use kg_core::{
    J, assess,
    bench::{emit, resources},
    hash, json, proof, search, string, timestamp,
};
use postgres::Transaction;
use std::{
    collections::BTreeMap,
    io::{BufRead, stdin},
    time::Instant,
};

fn cache_key(q: &J) -> String {
    let mut key = q.clone();
    for name in ["id", "snapshot", "versions"] {
        key.as_object_mut().unwrap().remove(name);
    }
    hash(&key)
}

fn decide(
    tx: &mut Transaction<'_>,
    arm: &str,
    p: &J,
    q: &J,
    history: &BTreeMap<String, String>,
    final_read: bool,
) -> Result<J> {
    let graph = matches!(arm, "A3" | "A4" | "A3-no-attempts");
    let scope = match string(&q["scope"]) {
        "production_department" => "doc->>'scope'='production_department'",
        "sales_department" => "doc->>'scope'='sales_department'",
        _ => anyhow::bail!("unknown KG-07 scope"),
    };
    let sql = store::PATHS.replace("doc->>'scope'='D0'", scope);
    ensure!(sql != store::PATHS, "scope predicate absent");
    let mut rows = store::read_paths(tx, q, p, true, &sql)?;
    let mut effective = p.clone();
    if arm == "A4"
        && tx
            .query_one(
                "SELECT EXISTS(SELECT FROM relations WHERE doc->>'provenance' LIKE 'review:%'
                AND (doc->>'at')::int<=$1 AND doc->>'access'=$2 AND doc->>'state'='approved')",
                &[
                    &(q["snapshot"].as_i64().context("snapshot")? as i32),
                    &string(&q["access"]),
                ],
            )?
            .get::<_, bool>(0)
    {
        effective["ontology"] = json!("O_growth/2");
    }
    let p = &effective;
    // A restricted cache cannot hide contradictory evidence.
    let guard = assess::evaluate(q, p, &rows, true)?;
    let protected = matches!(guard.status, "CONFLICT" | "UNRESOLVED");
    if arm == "A0" {
        rows.rows
            .retain(|v| final_read && v.obs["at"] == q["snapshot"]);
        rows.attempts
            .retain(|a| final_read && a["at"] == q["snapshot"]);
    }
    if arm == "A1" {
        let key = cache_key(q);
        rows.rows
            .retain(|v| history.get(string(&v.obs["id"])) == Some(&key));
        rows.attempts
            .retain(|a| history.get(string(&a["id"])) == Some(&key));
    }
    if arm == "A3-no-attempts" {
        rows.attempts.clear();
    }
    let result = if protected {
        guard
    } else {
        assess::evaluate(q, p, &rows, graph)?
    };
    search::finish(result, q, p, &rows.attempts)
}

fn step_id(q: &J) -> Result<()> {
    let mut key = q.clone();
    key.as_object_mut().context("object expected")?.remove("id");
    ensure!(q["id"] == hash(&key), "query digest");
    Ok(())
}

fn ingest(
    tx: &mut Transaction<'_>,
    db: &mut J,
    data: &J,
    k: i32,
    key: &str,
    labels: &mut BTreeMap<String, String>,
    graph: bool,
) -> Result<Vec<J>> {
    let mut added = vec![];
    for name in store::TABLES {
        if name == "relations" && !graph {
            continue;
        }
        let Some(rows) = data[name].as_array() else {
            continue;
        };
        ensure!(
            matches!(
                name,
                "relations"
                    | "assertions"
                    | "sources"
                    | "evidence"
                    | "versions"
                    | "observations"
                    | "attempts"
                    | "events"
            ),
            "unsupported write"
        );
        let prior = db[name].as_array_mut().unwrap();
        for r in rows {
            if let Some(old) = prior.iter().find(|old| old["id"] == r["id"]) {
                ensure!(
                    if name == "assertions" {
                        old["body"] == r["body"]
                    } else {
                        old == r
                    },
                    "immutable row changed"
                );
                continue;
            }
            if matches!(
                name,
                "attempts" | "observations" | "assertions" | "events" | "relations"
            ) {
                ensure!(r["at"] == k, "wrong publication position");
            }
            if name == "relations" {
                ensure!(
                    r["state"] == "approved"
                        && r["provenance"]
                            .as_str()
                            .is_some_and(|x| x.starts_with("review:")),
                    "unapproved edge"
                );
            }
            if name == "observations" || name == "attempts" {
                ensure!(labels.insert(string(&r["id"]).into(), key.into()).is_none());
            }
            store::insert(tx, name, &json!([r]))?;
            prior.push(r.clone());
            added.push(json!([name, r["id"]]));
        }
    }
    Ok(added)
}

fn trajectory(tx: &mut Transaction<'_>, spec: &J) -> Result<()> {
    let mut registry = spec["tables"].clone();
    let policy = &spec["policy"];
    let arm = string(&spec["arm"]);
    ensure!(matches!(
        arm,
        "A0" | "A1" | "A2" | "A3" | "A4" | "A3-no-attempts"
    ));
    let mut labels = BTreeMap::new();
    let mut original = vec![];
    let mut deliveries = vec![];
    let mut assessments = vec![];
    let steps = spec["steps"].as_array().context("steps")?;
    let before: J = tx.query_one(SPACE, &[])?.get(0);
    let lsn: String = tx
        .query_one("SELECT pg_current_wal_insert_lsn()::text", &[])?
        .get(0);
    for (i, s) in steps.iter().enumerate() {
        let k = i as i32 + 1;
        let q = &s["q"];
        let next = &s["next"];
        step_id(q)?;
        step_id(next)?;
        ensure!(q["snapshot"] == k && next["snapshot"] == k + 1 && cache_key(q) == cache_key(next));
        let start = Instant::now();
        let answer = decide(tx, arm, policy, q, &labels, false)?;
        let read_us = start.elapsed().as_micros();
        let sent = answer["dispatch"] == "SEND_A";
        let available = sent && !s["write"].is_null();
        let mut changes = vec![];
        let mut receipt = J::Null;
        tx.batch_execute("SAVEPOINT publication")?;
        if available {
            let mut packet = s["write"].clone();
            packet["attempts"][0]["key"]["ontology"] = answer["ontology"].clone();
            let w = &packet;
            ensure!(w["attempts"].as_array().is_some_and(|a| a.len() == 1));
            ensure!(
                w["attempts"][0]["subject"] == q["subject_id"]
                    && w["attempts"][0]["query"] == q["query"]
            );
            ensure!(
                w["attempts"][0]["result"] == "FOUND"
                    || w["assertions"].as_array().is_none_or(|x| x.is_empty())
            );
            let checks = kg_core::Batch {
                policy: policy.clone(),
                queries: vec![],
                tables: json!({"assertions":w["assertions"].as_array().cloned().unwrap_or_default(),
                    "observations":w["observations"].as_array().cloned().unwrap_or_default()}),
            };
            kg_core::validate(&checks)?;
            let key = cache_key(q);
            changes = ingest(tx, &mut registry, w, k + 1, &key, &mut labels, arm == "A4")?;
            // Re-delivery of an identical packet is a no-op.
            ensure!(
                ingest(tx, &mut registry, w, k + 1, &key, &mut labels, arm == "A4")?.is_empty()
            );
            receipt = json!({"id":s["receipt"],"position":k+1,"changes":hash(&json!(changes)),"payload":hash(w)});
            deliveries.push(receipt.clone());
        }
        store::seal(tx, policy, k + 1)?;
        tx.batch_execute("RELEASE SAVEPOINT publication")?;
        let write_us = start.elapsed().as_micros() - read_us;
        let after = decide(tx, arm, policy, next, &labels, true)?;
        let mut facts = answer["proof"].as_array().context("prior proof")?.clone();
        facts.extend(
            after["proof"]
                .as_array()
                .context("outcome proof")?
                .iter()
                .cloned(),
        );
        let record = json!({"id":q["id"],"access":q["access"],"facts":facts,"prior":answer,"after":after,"delivery":receipt,
            "missing_response":sent && !available});
        store::insert(tx, "research", &json!([record]))?;
        original.push(answer);
        assessments.push(record.clone());
        emit(
            json!({"event":"step","seq":i,"record":record,"added":changes,"read_us":read_us,
            "write_us":write_us,"elapsed_us":start.elapsed().as_micros()}),
        )?;
    }
    for (i, s) in steps.iter().enumerate() {
        ensure!(
            decide(tx, arm, policy, &s["q"], &labels, false)? == original[i],
            "historical drift at {i}"
        );
    }
    let mut actual: Vec<J> = tx
        .query("SELECT doc FROM research ORDER BY id", &[])?
        .iter()
        .map(|r| r.get(0))
        .collect();
    assessments.sort_by(|a, b| string(&a["id"]).cmp(string(&b["id"])));
    ensure!(assessments == actual);
    actual.clear();
    let records = store::roundtrip(tx, &registry)?;
    let space: J = tx.query_one(SPACE, &[])?.get(0);
    let wal: i64 = tx
        .query_one(
            "SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(),$1::text::pg_lsn)::bigint",
            &[&lsn],
        )?
        .get(0);
    emit(
        json!({"event":"trajectory","records":records,"decisions":hash(&json!(assessments)),
        "deliveries":hash(&json!(deliveries)),"historical":steps.len(),"before":before,"space":space,"wal":wal,"usage":resources()}),
    )
}

const SPACE: &str = "SELECT jsonb_build_object('bytes',sum(pg_total_relation_size(oid)), 'index_bytes',sum(pg_indexes_size(oid))) FROM pg_class WHERE relnamespace='kg01'::regnamespace AND relkind='r'";

// Run under the disposable owner, then roll back the temporary fixture role and test rows.
fn guard_checks(tx: &mut Transaction<'_>, spec: &J) -> Result<J> {
    let p = &spec["policy"];
    let mut q = spec["steps"][0]["q"].clone();
    q["subject_id"] = json!("fixture:future");
    let before = store::read(tx, &q, p, true)?;
    ensure!(!before.known);
    tx.batch_execute("SAVEPOINT reject_past")?;
    let e = tx
        .execute(
            "INSERT INTO entities(doc) VALUES($1)",
            &[&json!({"id":"fixture:future","kind":"company","at":1})],
        )
        .unwrap_err();
    ensure!(e.code() == Some(&postgres::error::SqlState::CHECK_VIOLATION));
    tx.batch_execute("ROLLBACK TO SAVEPOINT reject_past")?;
    let n = spec["steps"].as_array().context("steps")?.len() + 2;
    store::insert(
        tx,
        "entities",
        &json!([{"id":"fixture:future","kind":"company","at":n}]),
    )?;
    ensure!(!store::read(tx, &q, p, true)?.known);
    let mut revoked = 0;
    if let Some(row) = tx.query_opt("SELECT id FROM observations ORDER BY id LIMIT 1", &[])? {
        let id: String = row.get(0);
        ensure!(p["access_scope"] == "kg07:private");
        let sql = include_str!("../../adapters/postgres/reader.sql")
            .replace("public_fixture", "kg07:private");
        tx.batch_execute(&sql)?;
        for table in [
            "evidence",
            "versions",
            "assertions",
            "observations",
            "sources",
        ] {
            let check = "SELECT kg01.fixture_reader_observation_visible($1)";
            ensure!(tx.query_one(check, &[&id])?.get::<_, bool>(0));
            tx.batch_execute(&format!("REVOKE SELECT ON {table} FROM fixture_reader"))?;
            ensure!(!tx.query_one(check, &[&id])?.get::<_, bool>(0));
            tx.batch_execute(&format!("GRANT SELECT ON {table} TO fixture_reader"))?;
            revoked += 1;
        }
    }
    Ok(
        json!({"unsealed_entity_hidden":true, "closed_identity_sqlstate":"23514","partial_revokes":revoked}),
    )
}

fn main() -> Result<()> {
    let mut db = store::connect()?;
    store::init(&mut db)?;
    let mut root = None;
    let mut guards = J::Null;
    for line in stdin().lock().lines() {
        let spec: J = serde_json::from_str(&line?)?;
        let binding = hash(&spec["tables"]);
        if root.is_none() {
            store::stage(&mut db, &spec["tables"], 1, Some(&spec["policy"]))?;
            root = Some(binding.clone());
        }
        ensure!(root.as_ref() == Some(&binding));
        let mut tx = db.transaction()?;
        trajectory(&mut tx, &spec)?;
        if guards.is_null() {
            guards = guard_checks(&mut tx, &spec)?;
        }
        tx.rollback()?;
        store::roundtrip(&mut db, &spec["tables"])?;
        ensure!(
            db.query_one("SELECT count(*) FROM journal", &[])?
                .get::<_, i64>(0)
                == 1
        );
    }
    emit(json!({"event":"complete","usage":resources(),"guards":guards}))
}

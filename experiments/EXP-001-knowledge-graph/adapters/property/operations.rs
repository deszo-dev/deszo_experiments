//! D0 invariants not covered by answer equality. Ingest into canonical storage,
//! then publish a projection made from the records actually committed.
use super::{Delivery, Engine, inspect, projection, read};
use crate::{J, hash, json, string};
use anyhow::{Result, bail, ensure};
use kg_core::probes::{package, query, valid_edge};
use std::collections::BTreeSet;

fn counts(tables: &J, subject: &str) -> J {
    let batch = package(tables, subject);
    json!(
        [
            "assertions",
            "observations",
            "evidence",
            "versions",
            "sources"
        ]
        .map(|name| batch[name].as_array().unwrap().len())
    )
}

pub fn ingest(db: &mut dyn Engine, k1: &J, p: &J, queries: &[J]) -> Result<J> {
    let mut ops = json!({});
    let relations = k1["relations"].as_array().unwrap();
    let depth = p["max_hierarchy_edges"].as_u64().unwrap() as usize;
    for r in relations.iter().filter(|r| r["kind"] == "subclass_of") {
        ensure!(valid_edge(
            relations,
            string(&r["src"]),
            string(&r["dst"]),
            depth
        ));
    }
    ensure!(!valid_edge(
        relations,
        "class:enterprise_software",
        "class:ERP",
        depth
    ));
    ensure!(!valid_edge(relations, "class:ERP", "class:root", 0));
    ops["REJECT_RULE"] = json!({"rejected":["cycle","unbounded"]});

    let single = package(k1, "company:C100");
    let interrupted = package(k1, "company:C104");
    let mut race = package(k1, "company:C105");
    let mut base = k1.clone();
    for pack in [&single, &interrupted, &race] {
        for (name, rows) in pack.as_object().unwrap() {
            base[name]
                .as_array_mut()
                .unwrap()
                .retain(|r| !rows.as_array().unwrap().contains(r));
        }
    }
    ensure!(db.deliver(&base, Delivery::Normal)?);
    ensure!(db.cypher(super::PROOF)?.is_empty(), "premature publication");
    for _ in 0..100 {
        ensure!(db.deliver(&single, Delivery::Normal)?);
    }
    let mut collision = single.clone();
    collision["observations"][0]["method"] = json!("different");
    ensure!(!db.deliver(&collision, Delivery::Normal)?);
    ensure!(!db.deliver(&interrupted, Delivery::Interrupt)?);
    let interim = db.documents()?;
    let one = json!([1, 1, 1, 1, 1]);
    let delta = counts(&interim, "company:C100");
    ensure!(delta == one && counts(&interim, "company:C104") == json!([0, 0, 0, 0, 0]));
    ops["IDEMPOTENT"] = json!({"imports":100,"delta":delta,"collision_rejected":true});
    ensure!(db.deliver(&interrupted, Delivery::Normal)?);
    let second = race["observations"].as_array_mut().unwrap().pop().unwrap();
    ensure!(db.deliver(&race, Delivery::Race)?);
    let interim = db.documents()?;
    let after = counts(&interim, "company:C104");
    let after_race = counts(&interim, "company:C105");
    ensure!(after == one && after_race == one);
    ops["ATOMIC_REPLAY"] = json!({"before":0,"after":after});
    ensure!(db.deliver(&json!({"observations":[second]}), Delivery::Normal)?);
    let stored = db.documents()?;
    ensure!(
        projection::rows(&stored)? == projection::rows(k1)?,
        "staged data changed"
    );
    ops["CONCURRENT_REPLAY"] =
        json!({"after_race":after_race,"after_check":counts(&stored,"company:C105")});
    for (subject, key) in [
        ("company:C101", "NEW_EVIDENCE"),
        ("company:C102", "DISTINCT_KEYS"),
        ("company:C103", "NEW_VERSION"),
    ] {
        ops[key] = counts(&stored, subject);
    }
    db.load(&stored, p, 1)?;
    let q = query(queries, "company:C1");
    let mut other = q.clone();
    other["predicate_version"] = json!(2);
    other.as_object_mut().unwrap().remove("id");
    other["id"] = json!(hash(&other));
    let (both, _) = read::answers(db, &stored, p, &[q, other], 1)?;
    ops["VERSIONED"] = json!({"old":both[0]["id"],"new":both[1]["status"]});
    Ok(ops)
}

pub fn verify_saved(db: &mut dyn Engine, manifests: &[J], answer: &J) -> Result<()> {
    let state = db.saved()?;
    let mut expected = manifests.to_vec();
    expected.sort_by_key(|r| string(&r["id"]).to_owned());
    ensure!(
        state["research"] == json!(expected)
            && state["cache"] == json!([answer])
            && state["audit"] == json!([]),
        "changed archive or cache"
    );
    Ok(())
}

pub fn archive(ops: &mut J, probes: &J, first: &J) {
    let supply = &probes["supply"][0];
    ops["PATH_ONLY"] = json!({"path":[supply[0],supply[2]],"direct":!probes["direct"].as_array().unwrap().is_empty()});
    let research = &probes["archive"];
    ops["ARCHIVE_JOIN"] = json!({"archive":research[0]["archive"],"snapshot":research[0]["snapshot"],
        "candidates":research[0]["candidates"],"proof":research[0]["facts"],"assessment":first["id"]});
    ops["NEW_RESEARCH"] = json!({"manifests":[research[0]["id"],research[1]["id"]],"shared_result":research[0]["result"]});
}

// Application boundary for the single synthetic reader. Only the evaluator
// can cache an answer. The principal supplies a requirement, never a receipt.
fn request(db: &mut dyn Engine, action: &str, q: &J, p: &J) -> Result<J> {
    let state = db.saved()?;
    ensure!(
        state["audit"] == json!([]) && q["access"] == p["access_scope"],
        "denied"
    );
    match action {
        "proof" => {
            let data = db.documents()?;
            Ok(read::answers(db, &data, p, std::slice::from_ref(q), 2)?
                .0
                .remove(0))
        }
        "cache" => {
            let answer = &state["cache"][0];
            ensure!(
                answer["access"] == q["access"] && answer["requirement"] == q["id"],
                "cache miss"
            );
            Ok(answer.clone())
        }
        "counts" => {
            let rows = db.cypher(super::PROOF)?;
            Ok(json!(
                rows.iter()
                    .map(|r| string(&r[1]))
                    .collect::<BTreeSet<_>>()
                    .len()
            ))
        }
        "write" => {
            let a = request(db, "proof", q, p)?;
            db.save(&state["research"][0], &a)?;
            Ok(J::Null)
        }
        _ => bail!("denied"),
    }
}

pub fn retention(
    db: &mut dyn Engine,
    tables: &J,
    p: &J,
    queries: &[J],
    first: &J,
) -> Result<(J, J)> {
    let checks = read::acl(db, tables, queries, p)?;
    let q = query(queries, "company:C1");
    ensure!(request(db, "proof", &q, p)? == *first);
    ensure!(request(db, "cache", &q, p)? == *first);
    ensure!(request(db, "counts", &q, p)?.as_u64().unwrap() > 0);
    request(db, "write", &q, p)?;
    db.revoke()?;
    let mut denied = vec![];
    for action in ["proof", "cache", "counts", "write", "audit"] {
        ensure!(request(db, action, &q, p).unwrap_err().to_string() == "denied");
        denied.push(action);
    }

    // T60 uses C1's sole source. Include events referencing its orphaned assertion.
    let link = &first["proof"][0];
    let mut keys = vec![];
    let mut kept = tables.clone();
    for (name, field) in [
        ("assertions", "assertion"),
        ("observations", "observation"),
        ("sources", "source"),
        ("versions", "source_version"),
        ("evidence", "evidence"),
        ("events", "assertion"),
    ] {
        kept[name].as_array_mut().unwrap().retain(|d| {
            let remove = if name == "events" {
                d["assertion"] == link[field]
            } else {
                d["id"] == link[field]
            };
            if remove {
                keys.push(d["id"].clone());
            }
            !remove
        });
    }
    db.erase(link, &J::Array(keys))?;
    let after = after_erasure(db, p, queries)?;
    ensure!(after["graph"]["records"] == projection::rows(&kept)?);
    Ok((
        json!({"denied":denied,"acl_equivalence_checks":checks}),
        after,
    ))
}

pub fn after_erasure(db: &mut dyn Engine, p: &J, queries: &[J]) -> Result<J> {
    let q = query(queries, "company:C1");
    let saved = db.saved()?;
    ensure!(saved == json!({"cache":[],"research":[],"audit":["erased","revoked"]}));
    let (fresh, report) = inspect(db, 2, p)?;
    let (after, _) = read::answers(db, &fresh, p, &[q], 2)?;
    ensure!(after[0]["status"] == "MISSING" && after[0]["proof"] == json!([]));
    Ok(
        json!({"graph":report,"answer":after[0],"audit":saved["audit"],
        "ERASED":{"reopened":after[0]["status"],"cached":saved["cache"].as_array().unwrap().len(),
                  "proofs":after[0]["proof"].as_array().unwrap().len(),"audited":true}}),
    )
}

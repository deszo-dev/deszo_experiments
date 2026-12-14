//! Repeat the frozen KG-01/02 multi-source and invalid-write corpora.
use super::{Engine, inspect, native, projection};
use crate::{Batch, J, hash, json, string, validate};
use anyhow::{Result, ensure};
use kg_core::review;
use std::collections::BTreeSet;

// The fixture writer is exclusive during erasure. Keep only typed, affected
// records in the delete set. In particular an assertion may have another origin.
pub fn erase(db: &mut dyn Engine, tables: &J, source: &str) -> Result<J> {
    let mut kept = tables.clone();
    let mut keys = json!({});
    let mut removed = BTreeSet::from([source.to_string()]);
    let mut affected = BTreeSet::new();
    for (bucket, field) in [
        ("sources", "id"),
        ("versions", "source"),
        ("evidence", "version"),
        ("observations", "evidence"),
        ("assertions", "id"),
        ("events", "assertion"),
    ] {
        let mut ids = BTreeSet::new();
        if bucket == "assertions" {
            for obs in kept["observations"].as_array().unwrap() {
                affected.remove(string(&obs["assertion"]));
            }
            removed = std::mem::take(&mut affected);
        }
        kept[bucket].as_array_mut().unwrap().retain(|r| {
            if removed.contains(string(&r[field]))
                || (bucket == "events"
                    && r["replacement"]
                        .as_str()
                        .is_some_and(|v| removed.contains(v)))
            {
                ids.insert(string(&r["id"]).to_owned());
                if bucket == "observations" {
                    affected.insert(string(&r["assertion"]).to_owned());
                }
                false
            } else {
                true
            }
        });
        keys[bucket] = json!(ids);
        removed = ids;
    }
    ensure!(keys["sources"] == json!([source]));
    db.erase(source, &keys)?;
    ensure!(
        projection::rows(&db.documents()?)? == projection::rows(&kept)?,
        "unrelated record removed"
    );
    Ok(kept)
}

fn pair_queries(queries: &[J]) -> Vec<J> {
    queries
        .iter()
        .filter(|q| q["minimum"] == 2)
        .cloned()
        .collect()
}

pub fn audit(db: &mut dyn Engine, p: &J, queries: &[J]) -> Result<J> {
    let qs = pair_queries(queries);
    ensure!(qs.len() == 4);
    let saved = db.saved()?;
    ensure!(
        saved["cache"] == json!([])
            && saved["research"] == json!([])
            && saved["audit"] == json!(["erased", "erased", "erased", "erased"])
    );
    let (_, stats) = inspect(db, 2, p)?;
    let mut single = qs.clone();
    for q in &mut single {
        q["minimum"] = json!(1);
        q.as_object_mut().unwrap().remove("id");
        q["id"] = json!(hash(q));
    }
    let rebuilt = native::run(db, p, &qs, 2, false)?;
    let surviving = native::run(db, p, &single, 2, false)?;
    let mut report = vec![];
    for (i, q) in qs.iter().enumerate() {
        let a = &rebuilt["answers"][i];
        let b = &surviving["answers"][i];
        ensure!(
            a["status"] == "INSUFFICIENT_EVIDENCE"
                && a["need_search"] == true
                && a["proof"] == json!([])
        );
        ensure!(b["status"] == "SATISFIED" && b["proof"].as_array().unwrap().len() == 1);
        report.push(
            json!({"requirement":q["id"],"reopened":a["status"],"surviving_proof":b["proof"]}),
        );
    }
    Ok(
        json!({"erasure":report,"roundtrip":stats["records"],"projection":stats["projection"],
              "audit":saved["audit"],"recomputed":rebuilt["answers"]}),
    )
}

pub fn pairs(db: &mut dyn Engine, p: &J, queries: &[J], answers: &[J]) -> Result<J> {
    let pairs: Vec<_> = queries
        .iter()
        .zip(answers)
        .filter(|(q, _)| q["minimum"] == 2)
        .collect();
    ensure!(pairs.len() == 4);
    for (_, a) in &pairs {
        ensure!(a["status"] == "SATISFIED" && a["proof"].as_array().unwrap().len() == 2);
        db.save(&review::research(a), a)?;
    }
    let mut tables = db.documents()?;
    let mut log = vec![];
    for (i, (q, a)) in pairs.iter().enumerate() {
        let source = string(&a["proof"][i % 2]["source"]);
        let witness = &a["proof"][1 - i % 2];
        let state = db.saved()?;
        for name in ["cache", "research"] {
            ensure!(state[name].as_array().unwrap().len() == 4 - i);
        }
        tables = erase(db, &tables, source)?;
        let state = db.saved()?;
        for (bucket, table, doc) in [
            ("cache", "cached", (*a).clone()),
            ("research", "research", review::research(a)),
        ] {
            let remaining = state[bucket].as_array().unwrap();
            ensure!(
                remaining.len() == 3 - i && !remaining.contains(&doc),
                "stale receipt or excess invalidation"
            );
            for (_, other) in &pairs[i + 1..] {
                let wanted = if bucket == "cache" {
                    (*other).clone()
                } else {
                    review::research(other)
                };
                ensure!(remaining.contains(&wanted), "unrelated receipt invalidated");
            }
            ensure!(
                db.probe(table, &doc)?.is_some(),
                "reinserted an erased proof"
            );
        }
        let recalculated = native::run(db, p, std::slice::from_ref(*q), 2, false)?;
        ensure!(recalculated["answers"][0]["status"] == "INSUFFICIENT_EVIDENCE");
        log.push(json!({"source":source,"survivor":witness["source"],"deleted_index":i%2,"requirement":q["id"]}));
    }
    Ok(json!({"log":log,"after":audit(db,p,queries)?}))
}

pub fn integrity(db: &mut dyn Engine, input: &J) -> Result<J> {
    let seed: Batch = serde_json::from_value(input["seed"].clone())?;
    validate(&seed)?;
    let p = &seed.policy;
    db.load(&seed.tables, p, 1)?;
    let result = native::run(db, p, &seed.queries[..2], 1, false)?;
    let first = &result["answers"][0];
    let other = &result["answers"][1];
    let secret = review::private_answer(&seed, &input["hidden"])?;
    let research = review::research(first);
    db.save(&research, first)?;
    db.load(&input["hidden"], p, 2)?;
    ensure!(db.write_receipts(&[("cached", &secret)])?.is_none());
    let expected = db.saved()?;
    ensure!(
        expected["research"] == json!([research])
            && expected["cache"].as_array().unwrap().contains(first)
            && expected["cache"].as_array().unwrap().contains(&secret)
    );
    let (_, before) = inspect(db, 2, p)?;
    let mut writes = vec![];
    for probe in review::writes(input, first, other, &secret)? {
        let reason = db.probe(string(&probe["table"]), &probe["row"])?;
        ensure!(reason.is_some(), "accepted {}", probe["name"]);
        writes.push(review::record(&probe, false, reason.as_deref().unwrap()));
    }
    ensure!(
        expected == db.saved()? && before == inspect(db, 2, p)?.1,
        "rejected write left residue"
    );
    Ok(json!({"valid":first,"research":research,"writes":writes,"unchanged":true}))
}

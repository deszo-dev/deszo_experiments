//! Shared write probes for both adapters. Expected decisions stay in Python.
use crate::{
    Batch, J, assess, hash, json,
    model::{Observation, Slice},
    search,
};
use anyhow::{Result, ensure};

fn with_id(mut doc: J) -> J {
    doc.as_object_mut().unwrap().remove("id");
    doc["id"] = json!(hash(&doc));
    doc
}

pub fn research(a: &J) -> J {
    with_id(json!({"access":a["access"],"result":a["id"],"facts":a["proof"]}))
}

pub fn private_answer(batch: &Batch, t: &J) -> Result<J> {
    let q = &batch.queries[2];
    let mut p = batch.policy.clone();
    p["access_scope"] = q["access"].clone();
    let data = Slice {
        rows: vec![Observation {
            assertion: t["assertions"][0].clone(),
            obs: t["observations"][0].clone(),
            evidence: t["evidence"][0].clone(),
            version: t["versions"][0].clone(),
            source: t["sources"][0].clone(),
        }],
        known: true,
        paths: Default::default(),
        attempts: vec![],
        certificates: vec![],
    };
    let a = search::finish(assess::evaluate(q, &p, &data, true)?, q, &p, &[])?;
    ensure!(a["status"] == "SATISFIED" && a["access"] != batch.policy["access_scope"]);
    Ok(a)
}

pub fn writes(input: &J, first: &J, other: &J, hidden: &J) -> Result<Vec<J>> {
    ensure!(
        first["proof"].as_array().unwrap().len() == 2
            && other["proof"].as_array().unwrap().len() == 1
    );
    let mut probes = input["probes"].as_array().unwrap().clone();
    let mut push = |name: &str, answer: J| {
        let answer = with_id(answer);
        for (table, row) in [("cached", answer.clone()), ("research", research(&answer))] {
            probes.push(json!({"name":format!("R02/{table}/{name}"),"table":table,"row":row}));
        }
    };
    for field in [
        "assertion",
        "observation",
        "evidence",
        "source_version",
        "source",
    ] {
        for (kind, id) in [
            ("missing", json!("0".repeat(64))),
            ("crossed", other["proof"][0][field].clone()),
        ] {
            let mut altered = first.clone();
            ensure!(altered["proof"][1][field] != id);
            altered["proof"][1][field] = id;
            push(&format!("{kind}-{field}"), altered);
        }
    }
    for (field, value) in [
        ("origin", json!("other")),
        ("polarity", json!("negative")),
        ("object", other["proof"][0]["object"].clone()),
        ("quantifier", json!("exists")),
    ] {
        let mut altered = first.clone();
        ensure!(altered["proof"][1][field] != value);
        altered["proof"][1][field] = value;
        push(&format!("forged-{field}"), altered);
    }
    let mut relabelled = hidden.clone();
    relabelled["access"] = first["access"].clone();
    push("relabelled-private", relabelled);
    let mut malformed = first.clone();
    malformed["proof"][1]
        .as_object_mut()
        .unwrap()
        .remove("observation");
    push("absent-observation-field", malformed);
    // Additional cache-only constraints. The original 53-case control did
    // not exercise dependencies outside the observation proof.
    for (name, field, value) in [
        ("empty-proof", "proof", json!([])),
        ("different-subject", "subject", other["subject"].clone()),
        (
            "private-edge",
            "edges",
            json!([{"id":"hidden","version":1}]),
        ),
        ("wrong-version", "edges", json!([{"id":"erp","version":2}])),
        (
            "missing-attempt",
            "parts",
            json!([{"part":"A","attempt":"absent",
            "action":"HOLD","reason":"REUSE_ATTEMPT"}]),
        ),
        (
            "missing-certificate",
            "certificate",
            json!({"id":"absent",
            "subject":first["subject"],"access":first["access"]}),
        ),
    ] {
        let mut answer = first.clone();
        answer[field] = value;
        probes.push(json!({"name":format!("cache/{name}"),"table":"cached","row":with_id(answer)}));
    }
    Ok(probes)
}

pub fn record(probe: &J, accepted: bool, reason: &str) -> J {
    let row = &probe["row"];
    json!({"case":probe["name"],"table":probe["table"],"record":row["id"],
           "sha256":hash(row),"accepted":accepted,"reason":reason})
}

//! Logical erasure in the embedded adapter. The host and raw Store are trusted.
use crate::{
    query::{decide, resource, select},
    rdf::{exists, node, put, read, remove},
};
use anyhow::{Context, Result, bail, ensure};
use kg_core::{J, hash, json, probes::query, sha, string};
use oxigraph::{
    model::{Literal, NamedNode},
    store::{Store, Transaction},
};
use std::collections::HashSet;

enum Action<'a> {
    Proof(&'a J),
    Cached(&'a str),
    Count,
    Write(&'a J),
    Audit,
}

// An application principal never receives a raw Store handle. Authorization
// is read in the transaction before returning cached or reconstructed data.
fn request(store: &Store, action: Action, p: &J) -> Result<J> {
    let mut tx = store.start_transaction()?;
    ensure!(!exists(&tx, "audit", &node("audit", "revoked"))?, "denied");
    let scope = p["access_scope"]
        .as_str()
        .filter(|s| !s.is_empty())
        .context("denied")?;
    match action {
        Action::Proof(q) => decide(&tx, q, p),
        Action::Cached(id) => {
            let key = node("cached", id);
            ensure!(exists(&tx, "cached", &key)?, "cache miss");
            let answer = read(&tx, "cached", &key)?;
            ensure!(answer["access"] == scope, "cache miss");
            Ok(answer)
        }
        Action::Count => {
            // Count each assertion once, with at least one visible chain of evidence.
            let acl = Literal::from(scope);
            let text = format!(
                "SELECT DISTINCT ?a WHERE {{
                GRAPH g:assertions {{ ?a b:access_scope {acl} }}
                GRAPH g:observations {{ ?o l:assertion ?a ; l:evidence ?e }}
                GRAPH g:evidence {{ ?e l:version ?v }}
                GRAPH g:versions {{ ?v l:source ?s }}
                GRAPH g:sources {{ ?s f:access {acl} }}
            }}"
            );
            Ok(json!(select(&tx, &text)?.len()))
        }
        Action::Write(row) => {
            ensure!(row["access"] == scope, "denied");
            put(&mut tx, "cached", row)?;
            tx.commit()?;
            Ok(J::Null)
        }
        Action::Audit => bail!("denied"),
    }
}

pub fn revoke(store: &Store, queries: &[J], p: &J) -> Result<J> {
    let q = query(queries, "company:C1");
    let answer = request(store, Action::Proof(&q), p)?;
    let id = string(&answer["id"]);
    ensure!(request(store, Action::Cached(id), p)? == answer);
    request(store, Action::Write(&answer), p)?;
    ensure!(request(store, Action::Count, p)?.as_u64().unwrap() > 0);
    ensure!(request(store, Action::Audit, p).unwrap_err().to_string() == "denied");
    let mut tx = store.start_transaction()?;
    put(&mut tx, "audit", &json!({"id":"revoked"}))?;
    tx.commit()?;
    let mut denied = vec![];
    for (label, action) in [
        ("proof", Action::Proof(&q)),
        ("cache", Action::Cached(id)),
        ("counts", Action::Count),
        ("write", Action::Write(&answer)),
        ("audit", Action::Audit),
    ] {
        ensure!(request(store, action, p).unwrap_err().to_string() == "denied");
        denied.push(label);
    }
    Ok(json!({"denied":denied,"acl_equivalence_checks":crate::operations::acl(store,queries,p)?}))
}

fn dependent(tx: &Transaction, table: &str, pred: &str, id: &NamedNode) -> Result<Vec<NamedNode>> {
    select(
        tx,
        &format!("SELECT DISTINCT ?x WHERE {{ GRAPH g:{table} {{ ?x l:{pred} {id} }} }}"),
    )?
    .iter()
    .map(|row| resource(row, "x").cloned())
    .collect()
}

fn erase(store: &Store, sid: &str, expected_research: usize) -> Result<()> {
    let mut tx = store.start_transaction()?;
    let source = node("sources", sid);
    let mut stale = vec![];
    for (table, num) in [("research", expected_research), ("cached", 1)] {
        let links = dependent(&tx, table, "depends", &source)?;
        ensure!(links.len() == num, "missing dependency in {table}");
        for id in links {
            stale.push((table, read(&tx, table, &id)?));
            remove(&mut tx, table, &id)?;
        }
    }
    let mut assertions = HashSet::new();
    for version in dependent(&tx, "versions", "source", &source)? {
        for evidence in dependent(&tx, "evidence", "version", &version)? {
            for obs in dependent(&tx, "observations", "evidence", &evidence)? {
                let row = read(&tx, "observations", &obs)?;
                assertions.insert(node("assertions", string(&row["assertion"])));
                remove(&mut tx, "observations", &obs)?;
            }
            remove(&mut tx, "evidence", &evidence)?;
        }
        remove(&mut tx, "versions", &version)?;
    }
    for assertion in assertions {
        if dependent(&tx, "observations", "assertion", &assertion)?.is_empty() {
            for field in ["assertion", "replacement"] {
                for event in dependent(&tx, "events", field, &assertion)? {
                    remove(&mut tx, "events", &event)?;
                }
            }
            remove(&mut tx, "assertions", &assertion)?;
        }
    }
    let original = read(&tx, "sources", &source)?;
    remove(&mut tx, "sources", &source)?;
    put(&mut tx, "erased", &json!({"id":sha(sid.as_bytes())}))?;
    tx.commit()?;
    let mut replay = store.start_transaction()?;
    for (table, row) in stale {
        ensure!(put(&mut replay, table, &row).unwrap_err().to_string() == "erased dependency");
    }
    ensure!(
        put(&mut replay, "sources", &original)
            .unwrap_err()
            .to_string()
            == "erased source"
    );
    Ok(())
}

fn pairs<'a>(qs: &'a [J], answers: &'a [J]) -> impl Iterator<Item = (&'a J, &'a J)> {
    qs.iter().zip(answers).filter(|(q, _)| q["minimum"] == 2)
}

pub fn cache_pairs(store: &Store, queries: &[J], answers: &[J]) -> Result<()> {
    let mut tx = store.start_transaction()?;
    for (q, a) in pairs(queries, answers) {
        ensure!(a["status"] == "SATISFIED" && a["proof"].as_array().unwrap().len() == 2);
        put(&mut tx, "cached", a)?;
        put(
            &mut tx,
            "research",
            &json!({"id":hash(&q["id"]),"access":a["access"],"result":a["id"],"facts":a["proof"]}),
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn size(tx: &Transaction, graph: &str) -> Result<usize> {
    Ok(select(
        tx,
        &format!("SELECT ?x WHERE {{ GRAPH g:{graph} {{ ?x f:id ?id }} }}"),
    )?
    .len())
}

pub fn delete(store: &Store, queries: &[J], answers: &[J], suite: &str) -> Result<Vec<J>> {
    let mut log = vec![];
    if suite == "d0" {
        let source = string(&answers[0]["proof"][0]["source"]);
        erase(store, source, 2)?;
        log.push(json!({"source":source,"dependent_manifests":2,"dependent_cache":1}));
    } else if suite == "extra" {
        for (i, (q, a)) in pairs(queries, answers).enumerate() {
            let victim = string(&a["proof"][i % 2]["source"]);
            let survivor = string(&a["proof"][1 - i % 2]["source"]);
            {
                let tx = store.start_transaction()?;
                for name in ["cached", "research"] {
                    for sid in [victim, survivor] {
                        ensure!(dependent(&tx, name, "depends", &node("sources", sid))?.len() == 1);
                    }
                }
            }
            erase(store, victim, 1)?;
            let tx = store.start_transaction()?;
            for name in ["cached", "research"] {
                ensure!(size(&tx, name)? == 3 - i);
            }
            log.push(json!({"source":victim,"survivor":survivor,"requirement":q["id"],"deleted_index":i%2}));
        }
        ensure!(log.len() == 4);
    }
    Ok(log)
}

pub fn audit(store: &Store, queries: &[J], p: &J, suite: &str) -> Result<J> {
    let mut tx = store.start_transaction()?;
    ensure!(size(&tx, "cached")? == 0 && size(&tx, "research")? == 0);
    for graph in ["cached", "research"] {
        ensure!(
            select(
                &tx,
                &format!("SELECT * WHERE {{ GRAPH g:{graph} {{ ?x ?p ?o }} }} LIMIT 1")
            )?
            .is_empty()
        );
    }
    if suite == "d0" {
        ensure!(exists(&tx, "audit", &node("audit", "revoked"))? && size(&tx, "erased")? == 1);
        let q = query(queries, "company:C1");
        let a = decide(&tx, &q, p)?;
        ensure!(a["status"] == "MISSING" && a["proof"] == json!([]));
        drop(tx);
        ensure!(
            request(store, Action::Proof(&q), p)
                .unwrap_err()
                .to_string()
                == "denied"
        );
        return Ok(json!({"reopened":a["status"],"cached":0,"proofs":0,"audited":true}));
    }
    ensure!(suite == "extra" && size(&tx, "erased")? == 4);
    let mut results = vec![];
    for q in queries.iter().filter(|q| q["minimum"] == 2) {
        let fresh = decide(&tx, q, p)?;
        ensure!(
            fresh["status"] == "INSUFFICIENT_EVIDENCE"
                && fresh["need_search"] == true
                && fresh["proof"] == json!([])
        );
        let mut single = q.clone();
        single["minimum"] = json!(1);
        single.as_object_mut().unwrap().remove("id");
        single["id"] = json!(hash(&single));
        let reduced = decide(&tx, &single, p)?;
        ensure!(
            reduced["status"] == "SATISFIED" && reduced["proof"].as_array().unwrap().len() == 1
        );
        put(&mut tx, "cached", &reduced)?;
        let stored = read(&tx, "cached", &node("cached", string(&reduced["id"])))?;
        ensure!(stored == reduced);
        results.push(json!({"requirement":q["id"],"reopened":fresh["status"],"surviving_proof":stored["proof"]}));
    }
    Ok(json!(results)) // Roll back the rematerialization probe.
}

#[path = "ox_review.rs"]
pub mod ox_review;

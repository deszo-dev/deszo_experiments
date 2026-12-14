//! D0 storage probes. The crash phase runs in its own disposable process.
use crate::{
    query::{decide, literal, select},
    rdf::{self, node, put, read, seal, write},
};
use anyhow::{Result, ensure};
use kg_core::{
    Batch, J, hash, json,
    probes::{package, query, valid_edge},
    string,
};
use oxigraph::{
    model::Literal,
    store::{Store, Transaction},
};
use std::{
    sync::{Arc, Barrier},
    thread,
};

fn counts(tx: &Transaction, subject: &str) -> Result<J> {
    let subject = node("entities", subject);
    let rows = select(
        tx,
        &format!(
            "SELECT (COUNT(DISTINCT ?a) AS ?na) (COUNT(DISTINCT ?o) AS ?no)
        (COUNT(DISTINCT ?e) AS ?ne) (COUNT(DISTINCT ?v) AS ?nv) (COUNT(DISTINCT ?s) AS ?ns)
        WHERE {{
            GRAPH g:assertions {{ ?a l:subject {subject} }}
            OPTIONAL {{ GRAPH g:observations {{ ?o l:assertion ?a ; l:evidence ?e }}
              GRAPH g:evidence {{ ?e l:version ?v }} GRAPH g:versions {{ ?v l:source ?s }}
              GRAPH g:sources {{ ?s f:id ?id }} }}
        }}"
        ),
    )?;
    ensure!(rows.len() == 1);
    let mut result = vec![];
    for key in ["na", "no", "ne", "nv", "ns"] {
        result.push(literal(&rows[0], key)?.parse::<usize>()?);
    }
    Ok(json!(result))
}

fn deliver(store: &Store, data: &J) -> Result<()> {
    let mut tx = store.start_transaction()?;
    write(&mut tx, data, None)?;
    tx.commit()?;
    Ok(())
}

pub fn crash(store: &Store, tables: &J) -> Result<()> {
    ensure!(store.is_empty()?);
    let mut prior = store.start_transaction()?;
    put(&mut prior, "audit", &json!({"id":"committed"}))?;
    prior.commit()?;
    let mut tx = store.start_transaction()?;
    // The uncommitted package also needs its registry. All of it must roll back.
    for table in ["entities", "concepts", "predicates"] {
        for row in tables[table].as_array().unwrap() {
            put(&mut tx, table, row)?;
        }
    }
    write(&mut tx, &package(tables, "company:C104"), None)?;
    ensure!(counts(&tx, "company:C104")? == json!([1, 1, 1, 1, 1]));
    // Bypass Drop for both the live transaction and the store.
    std::process::exit(54)
}

pub fn ingest(store: &Store, batch: &Batch) -> Result<J> {
    let t = &batch.tables;
    let p = &batch.policy;
    let mut out = json!({});
    let rules = t["relations"].as_array().unwrap();
    let limit = p["max_hierarchy_edges"].as_u64().unwrap() as usize;
    for edge in rules.iter().filter(|r| r["kind"] == "subclass_of") {
        ensure!(valid_edge(
            rules,
            string(&edge["src"]),
            string(&edge["dst"]),
            limit
        ));
    }
    ensure!(
        !valid_edge(rules, "class:enterprise_software", "class:ERP", limit)
            && !valid_edge(rules, "class:ERP", "class:root", 0)
    );
    out["REJECT_RULE"] = json!({"rejected":["cycle","unbounded"]});
    let mut initial = t.clone();
    let single = package(t, "company:C100");
    let crash = package(t, "company:C104");
    let mut race = package(t, "company:C105");
    let mut upgrade = package(t, "company:C79");
    upgrade["predicates"] = json!(
        t["predicates"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["version"] == 2)
            .collect::<Vec<_>>()
    );
    for part in [&single, &crash, &race, &upgrade] {
        for (table, rows) in part.as_object().unwrap() {
            initial[table]
                .as_array_mut()
                .unwrap()
                .retain(|r| !rows.as_array().unwrap().contains(r));
        }
    }
    let one = json!([1, 1, 1, 1, 1]);
    let empty = json!([0, 0, 0, 0, 0]);
    {
        let mut tx = store.start_transaction()?;
        ensure!(read(&tx, "audit", &node("audit", "committed"))? == json!({"id":"committed"}));
        ensure!(
            counts(&tx, "company:C104")? == empty && tx.len()? == 1,
            "partial commit"
        );
        write(&mut tx, &initial, Some(1))?;
        tx.commit()?;
    }
    deliver(store, &crash)?;
    ensure!(counts(&store.start_transaction()?, "company:C104")? == one);
    out["ATOMIC_REPLAY"] = json!({"before":0,"after":one});
    let q = query(&batch.queries, "company:C1");
    let probe = |q: &J| -> Result<J> {
        let mut tx = store.start_transaction()?;
        seal(&mut tx, 1, p)?;
        decide(&tx, q, p) // discard tentative seal
    };
    let old = probe(&q)?;
    deliver(store, &upgrade)?;
    let mut new = q.clone();
    new["predicate_version"] = json!(2);
    new.as_object_mut().unwrap().remove("id");
    new["id"] = json!(hash(&new));
    ensure!(
        old["status"] == "SATISFIED" && probe(&q)? == old && probe(&new)?["status"] == "MISSING"
    );
    out["VERSIONED"] = json!({"old":old["id"],"new":"MISSING"});
    ensure!(counts(&store.start_transaction()?, "company:C100")? == empty);
    for _ in 0..100 {
        deliver(store, &single)?;
    }
    ensure!(counts(&store.start_transaction()?, "company:C100")? == one);
    let mut collision = single.clone();
    collision["observations"][0]["method"] = json!("different");
    ensure!(
        deliver(store, &collision)
            .unwrap_err()
            .to_string()
            .starts_with("immutable key collision")
    );
    out["IDEMPOTENT"] = json!({"imports":100,"delta":one,"collision_rejected":true});
    for (subject, reason, expected) in [
        ("company:C101", "NEW_EVIDENCE", json!([1, 2, 2, 2, 2])),
        ("company:C102", "DISTINCT_KEYS", json!([4, 4, 4, 4, 4])),
        ("company:C103", "NEW_VERSION", json!([1, 2, 2, 2, 1])),
    ] {
        let actual = counts(&store.start_transaction()?, subject)?;
        ensure!(actual == expected, "{reason}");
        out[reason] = actual;
    }
    let extra = race["observations"].as_array_mut().unwrap().pop().unwrap();
    let barrier = Arc::new(Barrier::new(2));
    let mut peers = vec![];
    for _ in 0..2 {
        let (s, b, docs) = (store.clone(), barrier.clone(), race.clone());
        peers.push(thread::spawn(move || {
            b.wait();
            deliver(&s, &docs)
        }));
    }
    for h in peers {
        h.join().unwrap()?;
    }
    ensure!(counts(&store.start_transaction()?, "company:C105")? == one);
    deliver(store, &json!({"observations":[extra]}))?;
    let after = counts(&store.start_transaction()?, "company:C105")?;
    ensure!(after == json!([1, 2, 1, 1, 1]));
    out["CONCURRENT_REPLAY"] = json!({"after_race":one,"after_check":after});
    let mut tx = store.start_transaction()?;
    seal(&mut tx, 1, p)?;
    tx.commit()?;
    Ok(out)
}

pub fn archive(store: &Store, queries: &[J], p: &J, out: &mut J) -> Result<()> {
    let mut tx = store.start_transaction()?;
    let a = node("entities", "company:C110");
    let c = node("entities", "company:C112");
    let predicate = node("predicates", "supplies@1");
    let rows = select(
        &tx,
        &format!(
            "SELECT ?first ?next WHERE {{ GRAPH g:assertions {{
       ?x l:subject {a} ; l:predicate {predicate} ; l:object ?middle ; f:id ?first .
       ?y l:subject ?middle ; l:predicate {predicate} ; l:object {c} ; f:id ?next .
       FILTER NOT EXISTS {{ ?z l:subject {a} ; l:predicate {predicate} ; l:object {c} }}
    }} }}"
        ),
    )?;
    ensure!(rows.len() == 1);
    out["PATH_ONLY"] =
        json!({"path":[literal(&rows[0],"first")?,literal(&rows[0],"next")?],"direct":false});
    let mut ids = vec![];
    let mut previous = None;
    for condition in ["> 10", ">= 11"] {
        let snapshot = Literal::from("archive@1");
        let rows = select(
            &tx,
            &format!(
                "SELECT ?id WHERE {{ GRAPH g:archive {{
              ?x f:snapshot {snapshot} ; f:growth ?g ; f:id ?id . FILTER(?g {condition})
        }} }} ORDER BY ?id"
            ),
        )?;
        ensure!(rows.len() == 1 && literal(&rows[0], "id")? == "company:C1");
        let candidates = [literal(&rows[0], "id")?];
        let q = query(queries, candidates[0]);
        let answer = decide(&tx, &q, p)?;
        ensure!(answer["status"] == "SATISFIED" && answer["proof"].as_array().unwrap().len() == 1);
        out["ARCHIVE_JOIN"] = json!({"candidates":candidates,"archive":"archive@1","snapshot":"K1",
            "proof":answer["proof"],"assessment":answer["id"]});
        let mut manifest = json!({"program":hash(&json!(format!("growth {condition}"))),"input":q["id"],"candidates":candidates,
             "archive":"archive@1","snapshot":"K1","as_of":q["as_of"],"access":q["access"],
             "policy":p["revision"],"ontology":p["ontology"],"rules":p["ruleset"],
             "adapter":"oxigraph@1","result":answer["id"],"facts":answer["proof"]});
        manifest["id"] = json!(hash(&manifest));
        ids.push(manifest["id"].clone());
        put(&mut tx, "research", &manifest)?;
        put(&mut tx, "cached", &answer)?;
        if let Some(old) = previous {
            let stored = read(&tx, "research", &node("research", string(&ids[0])))?;
            ensure!(
                stored == old
                    && stored["facts"] == manifest["facts"]
                    && stored["program"] != manifest["program"]
            );
        }
        previous = Some(manifest);
    }
    ensure!(ids[0] != ids[1]);
    out["NEW_RESEARCH"] =
        json!({"manifests":ids,"shared_result":out["ARCHIVE_JOIN"]["assessment"]});
    tx.commit()?;
    Ok(())
}

// Metamorphic ACL test at both K1 and K2. Discard the modified dataset.
pub fn acl(store: &Store, queries: &[J], p: &J) -> Result<usize> {
    let mut checked = 0;
    for subject in ["company:C16", "company:C17", "company:C87"] {
        for k in [1, 2] {
            let mut q = query(queries, subject);
            q["snapshot"] = json!(k);
            q.as_object_mut().unwrap().remove("id");
            q["id"] = json!(hash(&q));
            let mut tx = store.start_transaction()?;
            let original = decide(&tx, &q, p)?;
            for (table, prop) in [
                ("assertions", "b:access_scope"),
                ("sources", "f:access"),
                ("relations", "f:access"),
            ] {
                let rows = select(
                    &tx,
                    &format!(
                        r#"SELECT ?x WHERE {{ GRAPH g:{table} {{ ?x {prop} "tenant:other" }} }}"#
                    ),
                )?;
                for row in rows {
                    rdf::remove(&mut tx, table, crate::query::resource(&row, "x")?)?;
                }
            }
            ensure!(
                decide(&tx, &q, p)? == original,
                "private input changed response"
            );
            checked += 1;
        }
    }
    Ok(checked)
}

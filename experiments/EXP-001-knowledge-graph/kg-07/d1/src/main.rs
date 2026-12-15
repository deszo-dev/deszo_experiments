//! Offline projection for *only* the fixed K1 fixture profile.
//! Receive tables and a normalized question. Never receive labels or categories.
use anyhow::{Context, Result, ensure};
use kg_core::{
    Batch, J, assess, hash, json,
    model::{Edge, Observation, Paths, Slice, TABLES, roots},
    search, string, validate,
};
use std::collections::{BTreeSet, VecDeque};
use std::io::{BufRead, stdin};

fn rows<'a>(tables: &'a J, name: &str) -> &'a [J] {
    tables[name].as_array().expect("fixture table")
}

fn get<'a>(tables: &'a J, name: &str, id: &J) -> Result<&'a J> {
    rows(tables, name)
        .iter()
        .find(|r| r["id"] == *id)
        .with_context(|| format!("broken {name} reference"))
}

fn visible(r: &J, q: &J, p: &J) -> bool {
    r["at"] == q["snapshot"] && string(&r["recorded_at"]) <= string(&p["snapshots"]["K1"])
}

fn paths(t: &J, q: &J, p: &J, starts: Vec<String>) -> Result<Paths> {
    let mut out = Paths::default();
    let mut pending = VecDeque::new();
    for start in starts {
        pending.push_back((start.clone(), start, Vec::<Edge>::new()));
    }
    while let Some((start, node, path)) = pending.pop_front() {
        for r in rows(t, "relations").iter().filter(|r| {
            r["src"] == node
                && r["access"] == q["access"]
                && r["state"] == "approved"
                && visible(r, q, p)
        }) {
            ensure!(
                r["scope"] == "KG07-D1-synthetic/1"
                    && r["valid_time"] == json!({"from":null,"to":null}),
                "outside K1 profile"
            );
            let dst = string(&r["dst"]);
            let family = match string(&r["kind"]) {
                "subproperty_of" if node.ends_with("@1") && dst.ends_with("@1") => "predicate",
                "instance_of" if node.starts_with("item:") && dst.starts_with("class:") => "class",
                "subclass_of" if node.starts_with("class:") && dst.starts_with("class:") => "class",
                _ => continue,
            };
            let mut extended = path.clone();
            extended.push(Edge {
                id: string(&r["id"]).to_owned(),
                version: r["version"].as_i64().context("edge version")?,
            });
            ensure!(
                dst != start
                    && extended.len() <= p["max_hierarchy_edges"].as_u64().unwrap() as usize,
                "unbounded fixture hierarchy"
            );
            let key = (family.to_owned(), start.clone(), dst.to_owned());
            // Every reachable pair in this fixture has one path. Never choose a
            // convenient one silently if a future revision changes that assumption.
            ensure!(
                out.known.insert(key, extended.clone()).is_none(),
                "non-tree fixture"
            );
            pending.push_back((start.clone(), dst.to_owned(), extended));
        }
    }
    Ok(out)
}

fn project(b: &Batch, semantic: bool) -> Result<Slice> {
    let (t, q, p) = (&b.tables, &b.queries[0], &b.policy);
    ensure!(
        q["access"] == p["access_scope"]
            && q["snapshot"] == 1
            && q["as_of"] == p["as_of"]
            && q["historical"].is_null()
            && rows(t, "certificates").is_empty()
            && rows(t, "events").is_empty()
            && rows(t, "archive").is_empty(),
        "unsupported fixture profile"
    );
    let subject = &q["subject_id"];
    let known = rows(t, "entities")
        .iter()
        .any(|r| r["kind"] == "company" && r["state"] == "approved" && r["id"] == *subject);
    let mut observations = Vec::new();
    for obs in rows(t, "observations") {
        let a = get(t, "assertions", &obs["assertion"])?;
        let body = &a["body"];
        if body["subject_id"] != *subject
            || body["access_scope"] != q["access"]
            || !visible(a, q, p)
            || !visible(obs, q, p)
        {
            continue;
        }
        let e = get(t, "evidence", &obs["evidence"])?;
        let v = get(t, "versions", &e["version"])?;
        let s = get(t, "sources", &v["source"])?;
        if s["access"] == q["access"] {
            observations.push(Observation {
                assertion: a.clone(),
                obs: obs.clone(),
                evidence: e.clone(),
                version: v.clone(),
                source: s.clone(),
            });
        }
    }
    observations.sort_by_key(|r| {
        (
            string(&r.assertion["id"]).to_owned(),
            string(&r.obs["id"]).to_owned(),
        )
    });
    let attempts: Vec<_> = rows(t, "attempts")
        .iter()
        .filter(|r| r["subject"] == *subject && r["access"] == q["access"] && visible(r, q, p))
        .cloned()
        .collect();
    ensure!(attempts.len() <= 1, "unsupported attempt multiplicity");
    let paths = paths(t, q, p, roots(&observations, q, p, semantic))?;
    Ok(Slice {
        known,
        rows: observations,
        paths,
        attempts,
        certificates: vec![],
    })
}

fn evaluate(b: &Batch, semantic: bool) -> Result<J> {
    let q = &b.queries[0];
    let s = project(b, semantic)?;
    let d = assess::evaluate(q, &b.policy, &s, semantic)?;
    search::finish(d, q, &b.policy, &s.attempts)
}

fn main() -> Result<()> {
    let policy: J = serde_json::from_str(include_str!("../../../kg-00/policy.json"))?;
    for line in stdin().lock().lines() {
        let mut input: J = serde_json::from_str(&line?)?;
        let digest = hash(&input);
        ensure!(
            input.as_object().is_some_and(|m| m.len() == 2
                && m.contains_key("tables")
                && m.contains_key("query"))
        );
        let data = Batch {
            tables: input["tables"].take(),
            queries: vec![input["query"].take()],
            policy: policy.clone(),
        };
        ensure!(
            data.tables
                .as_object()
                .is_some_and(|m| m.len() == TABLES.len())
        );
        for table in TABLES {
            let values = rows(&data.tables, table);
            let ids: BTreeSet<_> = values.iter().map(|r| string(&r["id"])).collect();
            ensure!(ids.len() == values.len(), "duplicate ID");
        }
        validate(&data)?;
        kg_core::bench::emit(json!({"input_sha256":digest,
            "B0":evaluate(&data,false)?, "B1":evaluate(&data,true)?}))?;
    }
    Ok(())
}

//! D0 batch queries. Resolve only chains and arcs actually returned by Cypher.
//! No database writes run concurrently with these reads.
use super::{ARCS, Engine, PROOF};
use crate::{
    J, assess, json,
    proof::{self, Quality},
    search, string, timestamp,
};
use anyhow::{Context, Result, ensure};
use kg_core::model::{Edge, Observation, Paths, Slice, roots};
use std::collections::{BTreeMap, HashSet};

struct View<'a> {
    tables: &'a J,
    chains: Vec<J>,
    arcs: Vec<J>,
    documents: BTreeMap<(&'a str, &'a str), &'a J>,
}

impl<'a> View<'a> {
    fn canonical(tables: &'a J) -> Self {
        let mut documents = BTreeMap::new();
        for (bucket, rows) in tables.as_object().unwrap() {
            for doc in rows.as_array().unwrap() {
                documents.insert((bucket.as_str(), string(&doc["id"])), doc);
            }
        }
        let arcs = tables["relations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["access"] == "public_fixture")
            .map(|r| json!([r["id"], r["src"], r["dst"]]))
            .collect();
        let mut chains = vec![];
        for o in tables["observations"].as_array().unwrap() {
            let a = documents[&("assertions", string(&o["assertion"]))];
            let e = documents[&("evidence", string(&o["evidence"]))];
            let v = documents[&("versions", string(&e["version"]))];
            let s = documents[&("sources", string(&v["source"]))];
            if a["body"]["access_scope"] == "public_fixture" && s["access"] == "public_fixture" {
                chains.push(json!([
                    a["body"]["subject_id"],
                    a["id"],
                    o["id"],
                    e["id"],
                    v["id"],
                    s["id"]
                ]));
            }
        }
        chains.sort_by_cached_key(J::to_string);
        Self {
            tables,
            chains,
            arcs,
            documents,
        }
    }

    fn new(db: &mut dyn Engine, tables: &'a J) -> Result<Self> {
        let mut view = Self::canonical(tables);
        let mut chains = db.cypher(PROOF)?;
        chains.sort_by_cached_key(J::to_string);
        ensure!(
            chains == view.chains,
            "Cypher proof join incomplete or disallowed"
        );
        view.chains = chains;
        view.arcs = db.cypher(ARCS)?;
        Ok(view)
    }

    fn evaluate(&self, q: &J, p: &J) -> Result<J> {
        let s = self.slice(q, p)?;
        search::finish(assess::evaluate(q, p, &s, true)?, q, p, &s.attempts)
    }

    fn lookup(&self, bucket: &str, id: &J) -> &J {
        self.documents[&(bucket, string(id))]
    }

    fn paths(&self, q: &J, p: &J, rows: &[Observation]) -> Result<Paths> {
        let k = q["snapshot"].as_i64().context("snapshot")?;
        let mut graph: BTreeMap<&str, Vec<(&J, Quality)>> = BTreeMap::new();
        for arc in &self.arcs {
            let r = self.lookup("relations", &arc[0]);
            ensure!(arc[1] == r["src"] && arc[2] == r["dst"]);
            if r["access"] != q["access"]
                || r["at"].as_i64().context("position")? > k
                || r["scope"] != "D0"
                || r["state"] != "approved"
                || !matches!(
                    string(&r["kind"]),
                    "instance_of" | "subclass_of" | "subproperty_of"
                )
            {
                continue;
            }
            let state = proof::validity(r, proof::window(q)?, false)?;
            if state != Quality::Unrelated {
                graph.entry(string(&arc[1])).or_default().push((r, state));
            }
        }
        let depth = p["max_hierarchy_edges"].as_u64().context("limit")? as usize;
        ensure!((1..=16).contains(&depth));
        let mut paths = Paths::default();
        for root in roots(rows, q, p, true) {
            let mut todo = vec![(
                root.as_str(),
                "",
                Vec::<Edge>::new(),
                HashSet::from([root.as_str()]),
                false,
            )];
            while let Some((src, family, chain, seen, uncertain)) = todo.pop() {
                for &(r, state) in graph.get(src).into_iter().flatten() {
                    let kind = string(&r["kind"]);
                    let group = if kind == "subproperty_of" {
                        "predicate"
                    } else {
                        "class"
                    };
                    let dst = string(&r["dst"]);
                    if seen.contains(dst)
                        || (!chain.is_empty() && (family != group || kind == "instance_of"))
                    {
                        continue;
                    }
                    if chain.len() == depth {
                        paths.incomplete.insert((group.into(), root.clone()));
                        continue;
                    }
                    let mut next = chain.clone();
                    next.push(Edge {
                        id: string(&r["id"]).into(),
                        version: r["version"].as_i64().context("version")?,
                    });
                    let key = (group.into(), root.clone(), dst.into());
                    let possible = uncertain || state == Quality::Unknown;
                    if possible {
                        paths.uncertain.insert(key);
                    } else if paths.known.get(&key).is_none_or(|old| {
                        next.len() < old.len()
                            || next.len() == old.len()
                                && next.iter().map(|e| &e.id).lt(old.iter().map(|e| &e.id))
                    }) {
                        paths.known.insert(key, next.clone());
                    }
                    let mut visited = seen.clone();
                    visited.insert(dst);
                    todo.push((dst, group, next, visited, possible));
                }
            }
        }
        Ok(paths)
    }

    fn slice(&self, q: &J, p: &J) -> Result<Slice> {
        let id = &q["subject_id"];
        let known = self
            .documents
            .get(&("entities", string(id)))
            .is_some_and(|d| d["kind"] == "company");
        let k = q["snapshot"].as_i64().context("position")?;
        let visible = |r: &J| r["at"].as_i64().is_some_and(|pos| pos <= k);
        let end = proof::window(q)?.1;
        let mut rows = Vec::new();
        'chain: for c in self.chains.iter().filter(|c| c[0] == *id) {
            let a = self.lookup("assertions", &c[1]);
            let o = self.lookup("observations", &c[2]);
            if !visible(a) || !visible(o) {
                continue;
            }
            for x in self.tables["events"].as_array().unwrap() {
                if x["assertion"] == a["id"]
                    && visible(x)
                    && x["access"] == q["access"]
                    && (x["kind"] == "retracted" || timestamp(&x["effective"])? < end)
                {
                    continue 'chain;
                }
            }
            rows.push(Observation {
                assertion: a.clone(),
                obs: o.clone(),
                evidence: self.lookup("evidence", &c[3]).clone(),
                version: self.lookup("versions", &c[4]).clone(),
                source: self.lookup("sources", &c[5]).clone(),
            });
        }
        rows.sort_by(|a, b| {
            (string(&a.assertion["id"]), string(&a.obs["check_id"]))
                .cmp(&(string(&b.assertion["id"]), string(&b.obs["check_id"])))
        });
        let auxiliary = |name: &str| {
            let mut docs: Vec<_> = self.tables[name]
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| r["subject"] == *id && r["access"] == q["access"] && visible(r))
                .cloned()
                .collect();
            docs.sort_by(|a, b| {
                b["finished"]
                    .as_str()
                    .cmp(&a["finished"].as_str())
                    .then_with(|| string(&a["id"]).cmp(string(&b["id"])))
            });
            docs
        };
        let paths = self.paths(q, p, &rows)?;
        Ok(Slice {
            known,
            rows,
            paths,
            attempts: auxiliary("attempts"),
            certificates: auxiliary("certificates"),
        })
    }
}

pub fn answers(
    db: &mut dyn Engine,
    tables: &J,
    p: &J,
    queries: &[J],
    k: i64,
) -> Result<(Vec<J>, usize)> {
    ensure!(p["access_scope"] == "public_fixture");
    let view = View::new(db, tables)?;
    let mut results = vec![];
    for q in queries {
        ensure!(q["access"] == p["access_scope"] && matches!(q["snapshot"].as_i64(), Some(1 | 2)));
        if q["snapshot"].as_i64().unwrap() > k {
            continue;
        }
        let answer = if let Some(ms) = q["timeout_ms"].as_u64() {
            db.cancel(ms)?;
            search::finish(assess::Decision::truncated(), q, p, &[])?
        } else if q["projection"]
            .as_i64()
            .is_some_and(|at| at < q["snapshot"].as_i64().unwrap())
        {
            // T53. Ignore all projected links and reconstruct from canonical records.
            View::canonical(tables).evaluate(q, p)?
        } else {
            view.evaluate(q, p)?
        };
        results.push(answer);
    }
    Ok((results, view.chains.len()))
}

pub fn acl(db: &mut dyn Engine, tables: &J, queries: &[J], p: &J) -> Result<usize> {
    let view = View::new(db, tables)?;
    let public = View::canonical(tables);
    let mut checked = 0;
    for subject in ["company:C16", "company:C17", "company:C87"] {
        for k in [1, 2] {
            let mut q = kg_core::probes::query(queries, subject);
            q["snapshot"] = json!(k);
            q.as_object_mut().unwrap().remove("id");
            q["id"] = json!(crate::hash(&q));
            ensure!(
                view.evaluate(&q, p)? == public.evaluate(&q, p)?,
                "private data affected answer"
            );
            checked += 1;
        }
    }
    Ok(checked)
}

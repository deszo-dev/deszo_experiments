//! All premises for one assessment are read from one RocksDB transaction.
use crate::rdf::{PREFIX, exists, node, read};
use anyhow::{Context, Result, bail, ensure};
use kg_core::{
    J, assess, hash, json,
    model::{Edge, Observation, Paths, Slice, roots},
    proof::{self, Quality},
    search, string,
};
use oxigraph::{
    model::{Literal, NamedNode, Term},
    sparql::{
        CancellationToken, QueryEvaluationError, QueryResults, QuerySolution, SparqlEvaluator,
    },
    store::{Store, Transaction},
};
use std::collections::{HashMap, HashSet};

pub fn select(tx: &Transaction, text: &str) -> Result<Vec<QuerySolution>> {
    let QueryResults::Solutions(rows) = SparqlEvaluator::new()
        .parse_query(&format!("{PREFIX}{text}"))?
        .on_transaction(tx)
        .execute()?
    else {
        bail!("expected SELECT")
    };
    Ok(rows.collect::<Result<_, _>>()?)
}

pub fn resource<'a>(row: &'a QuerySolution, key: &str) -> Result<&'a NamedNode> {
    let Some(Term::NamedNode(id)) = row.get(key) else {
        bail!("unbound node {key}")
    };
    Ok(id)
}

pub fn literal<'a>(row: &'a QuerySolution, key: &str) -> Result<&'a str> {
    let Some(Term::Literal(x)) = row.get(key) else {
        bail!("unbound literal {key}")
    };
    Ok(x.value())
}

fn observations(q: &J) -> Result<String> {
    let company = node("entities", string(&q["subject_id"]));
    let acl = Literal::from(string(&q["access"]));
    let k = q["snapshot"].as_i64().context("snapshot")?;
    let end = proof::window(q)?.1;
    Ok(format!(
        r#"SELECT ?a ?o ?e ?v ?s WHERE {{
        GRAPH g:assertions {{ ?a l:subject {company} ; b:access_scope {acl} ; f:at ?aK ; f:id ?aid }}
        GRAPH g:observations {{ ?o l:assertion ?a ; l:evidence ?e ; f:at ?oK ; f:check_id ?check }}
        GRAPH g:evidence {{ ?e l:version ?v }}
        GRAPH g:versions {{ ?v l:source ?s }}
        GRAPH g:sources {{ ?s f:access {acl} }}
        FILTER(?aK <= {k} && ?oK <= {k})
        FILTER NOT EXISTS {{
            GRAPH g:events {{ ?ev l:assertion ?a ; f:at ?evK ; f:access {acl} ; f:kind ?kind ; l:effective ?effective }}
            FILTER(?evK <= {k} && (?kind = "retracted" || ?effective < {end}))
        }}
    }} ORDER BY ?aid ?check"#
    ))
}

fn arcs(q: &J, src: &str) -> String {
    let acl = Literal::from(string(&q["access"]));
    let k = q["snapshot"].as_i64().unwrap();
    let src = Literal::from(src);
    format!(
        r#"SELECT ?edge WHERE {{ GRAPH g:relations {{
        ?edge f:src {src} ; f:access {acl} ; f:at ?k ; f:scope "D0" ; f:state "approved" ; f:kind ?kind .
        FILTER(?k <= {k} && ?kind IN ("instance_of", "subclass_of", "subproperty_of"))
    }} }}"#
    )
}

pub fn plans(store: &Store, q: &J) -> Result<J> {
    let mut result = json!({});
    for (key, query) in [
        ("evidence", observations(q)?),
        ("adjacency", arcs(q, string(&q["target"]["id"]))),
    ] {
        let text = format!("{PREFIX}{query}");
        let (rows, plan) = SparqlEvaluator::new()
            .parse_query(&text)?
            .on_store(store)
            .explain();
        let QueryResults::Solutions(iter) = rows? else {
            bail!("plan")
        };
        let count = iter.collect::<Result<Vec<_>, _>>()?.len();
        let mut buf = Vec::new();
        plan.write_in_json(&mut buf)?;
        result[key] =
            json!({"query":text,"results":count,"plan":serde_json::from_slice::<J>(&buf)?});
    }
    Ok(result)
}

// Paths have to carry the actual ordered edge IDs and versions. An unbounded
// property path alone would lose these witnesses as well as the truncation flag.
fn paths(tx: &Transaction, q: &J, p: &J, rows: &[Observation]) -> Result<Paths> {
    let window = proof::window(q)?;
    let limit = p["max_hierarchy_edges"].as_u64().context("depth")? as usize;
    ensure!((1..=16).contains(&limit));
    let mut out = Paths::default();
    let mut adjacency = HashMap::new();
    for root in roots(rows, q, p, true) {
        let mut todo = vec![(
            root.clone(),
            "",
            Vec::<Edge>::new(),
            HashSet::from([root.clone()]),
            false,
        )];
        while let Some((src, family, path, seen, possible)) = todo.pop() {
            if !adjacency.contains_key(&src) {
                let mut links = vec![];
                for row in select(tx, &arcs(q, &src))? {
                    let edge = read(tx, "relations", resource(&row, "edge")?)?;
                    let state = proof::validity(&edge, window, false)?;
                    if state != Quality::Unrelated {
                        links.push((edge, state));
                    }
                }
                adjacency.insert(src.clone(), links);
            }
            for (r, state) in &adjacency[&src] {
                let kind = string(&r["kind"]);
                let group = if kind == "subproperty_of" {
                    "predicate"
                } else {
                    "class"
                };
                if !path.is_empty() && (group != family || kind == "instance_of") {
                    continue;
                }
                let dst = string(&r["dst"]).to_owned();
                if seen.contains(&dst) {
                    continue;
                }
                if path.len() == limit {
                    out.incomplete.insert((group.to_owned(), root.clone()));
                    continue;
                }
                let mut next = path.clone();
                next.push(Edge {
                    id: string(&r["id"]).to_owned(),
                    version: r["version"].as_i64().context("edge version")?,
                });
                let key = (group.to_owned(), root.clone(), dst.clone());
                let uncertain = possible || *state == Quality::Unknown;
                if uncertain {
                    out.uncertain.insert(key);
                } else if out.known.get(&key).is_none_or(|old| {
                    next.len() < old.len()
                        || (next.len() == old.len()
                            && next.iter().map(|e| &e.id).lt(old.iter().map(|e| &e.id)))
                }) {
                    out.known.insert(key, next.clone());
                }
                let mut visited = seen.clone();
                visited.insert(dst.clone());
                todo.push((dst, group, next, visited, uncertain));
            }
        }
    }
    Ok(out)
}

fn timeout(tx: &Transaction, ms: u64, snapshot: &str) -> Result<()> {
    // The evidence join for T49 can be empty. Cancel the mandatory snapshot
    // read, which always has a row for an available snapshot.
    let seal = node("journal", snapshot);
    let text = format!("SELECT ?policy WHERE {{ GRAPH g:journal {{ {seal} f:policy ?policy }} }}");
    let token = CancellationToken::new();
    let QueryResults::Solutions(mut rows) = SparqlEvaluator::new()
        .with_cancellation_token(token.clone())
        .parse_query(&format!("{PREFIX}{text}"))?
        .on_transaction(tx)
        .execute()?
    else {
        bail!("timeout probe")
    };
    std::thread::sleep(std::time::Duration::from_millis(ms));
    token.cancel();
    ensure!(
        matches!(rows.next(), Some(Err(QueryEvaluationError::Cancelled))),
        "expected SPARQL cancellation"
    );
    Ok(())
}

pub fn decide(tx: &Transaction, q: &J, p: &J) -> Result<J> {
    ensure!(q["access"] == p["access_scope"], "unauthorized scope");
    let k = q["snapshot"].as_i64().context("snapshot")?;
    let snapshot = format!("K{k}");
    if let Some(ms) = q["timeout_ms"].as_u64() {
        timeout(tx, ms, &snapshot)?;
        return search::finish(assess::Decision::truncated(), q, p, &[]);
    }
    let seal = read(tx, "journal", &node("journal", &snapshot))?;
    ensure!(
        seal["policy"] == hash(p) && seal["at"] == p["snapshots"][&snapshot],
        "snapshot mismatch"
    );
    let company = node("entities", string(&q["subject_id"]));
    let known =
        exists(tx, "entities", &company)? && read(tx, "entities", &company)?["kind"] == "company";
    let text = observations(q)?;
    let mut rows = vec![];
    for row in select(tx, &text)? {
        rows.push(Observation {
            assertion: read(tx, "assertions", resource(&row, "a")?)?,
            obs: read(tx, "observations", resource(&row, "o")?)?,
            evidence: read(tx, "evidence", resource(&row, "e")?)?,
            version: read(tx, "versions", resource(&row, "v")?)?,
            source: read(tx, "sources", resource(&row, "s")?)?,
        });
    }
    let accessible = |table: &str| -> Result<Vec<J>> {
        let acl = Literal::from(string(&q["access"]));
        let order = if table == "attempts" {
            "; f:finished ?finished"
        } else {
            ""
        };
        let text = format!(
            "SELECT ?x WHERE {{ GRAPH g:{table} {{ ?x l:subject {company} ; f:access {acl} ; f:at ?at ; f:id ?id {order} . FILTER(?at <= {k}) }} }} ORDER BY DESC(?finished) ?id"
        );
        select(tx, &text)?
            .iter()
            .map(|r| read(tx, table, resource(r, "x")?))
            .collect()
    };
    let paths = paths(tx, q, p, &rows)?;
    let slice = Slice {
        known,
        rows,
        paths,
        attempts: accessible("attempts")?,
        certificates: accessible("certificates")?,
    };
    search::finish(assess::evaluate(q, p, &slice, true)?, q, p, &slice.attempts)
}

pub fn assess_batch(store: &Store, queries: &[J], p: &J) -> Result<Vec<J>> {
    let tx = store.start_transaction()?;
    queries
        .iter()
        .map(|q| decide(&tx, q, p).with_context(|| format!("requirement {}", q["id"])))
        .collect()
}

#[test]
fn timeout_cancels_the_required_snapshot_read() -> Result<()> {
    let store = Store::new()?;
    let mut tx = store.start_transaction()?;
    crate::rdf::seal(&mut tx, 1, &json!({"snapshots":{"K1":"time"}}))?;
    timeout(&tx, 1, "K1")
}

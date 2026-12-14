//! Rooted reads. These entry points take queries and policy, never an exported dataset.
use super::{Engine, age::Age, neo::Neo};
use crate::{J, assess, hash, json, proof, search, store, string};
use anyhow::{Context, Result, ensure};
use kg_core::model::{Edge, Observation, Paths, Slice, roots};
use std::time::Instant;

#[derive(Default)]
pub(super) struct Trace {
    proof_rows: usize,
    roots: usize,
    returned_paths: usize,
    depth_exceeded: usize,
    fallback: usize,
    queries: usize,
    plans: J,
}

impl Trace {
    fn record(&mut self, stage: &str, query: &str, plan: J) {
        self.plans[stage] = json!({"query":query,"explain":plan});
    }
}

pub(super) fn run(db: &mut dyn Engine, policy: &J, qs: &[J], k: i64, explain: bool) -> Result<J> {
    ensure!(policy["access_scope"] == "public_fixture");
    let mut stats = Trace::default();
    let start = Instant::now();
    let mut answers = vec![];
    for q in qs {
        ensure!(
            q["access"] == policy["access_scope"] && matches!(q["snapshot"].as_i64(), Some(1 | 2))
        );
        if q["snapshot"].as_i64().unwrap() > k {
            continue;
        }
        let a = if let Some(ms) = q["timeout_ms"].as_u64() {
            db.cancel(ms)?;
            search::finish(assess::Decision::truncated(), q, policy, &[])?
        } else {
            let prior = stats.fallback;
            let slice = db.targeted(q, policy, &mut stats, false)?;
            stats.proof_rows += slice.rows.len();
            let mut effective = q.clone();
            if stats.fallback > prior && q["projection"].is_null() {
                // Preserve the incoming requirement ID. Only the read route changed.
                effective["projection"] = json!(k - 1);
            }
            search::finish(
                assess::evaluate(q, policy, &slice, true)?,
                &effective,
                policy,
                &slice.attempts,
            )?
        };
        answers.push(a);
    }
    let us = start.elapsed().as_micros();
    if explain {
        let mut sample = Trace::default();
        for q in qs {
            if q["timeout_ms"].is_null() && q["snapshot"] == 1 {
                db.targeted(q, policy, &mut sample, true)?;
                if !sample.plans["paths"].is_null() {
                    break;
                }
            }
        }
        ensure!(!sample.plans["proof"].is_null() && !sample.plans["paths"].is_null());
        stats.plans = sample.plans;
    }
    Ok(
        json!({"answers":answers,"elapsed_us":us,"plans":stats.plans,"trace":{
        "proof_rows":stats.proof_rows,"roots":stats.roots,"paths":stats.returned_paths,
        "depth_exceeded":stats.depth_exceeded,"fallback":stats.fallback,"statements":stats.queries}}),
    )
}

pub(super) fn plans(db: &mut dyn Engine, q: &J, p: &J) -> Result<J> {
    let mut trace = Trace::default();
    db.targeted(q, p, &mut trace, true)?;
    ensure!(!trace.plans["proof"].is_null() && !trace.plans["paths"].is_null());
    Ok(trace.plans)
}

// Engines enumerate and filter whole paths, including a one-edge lookahead.
// Rust selects the shortest, lexicographically first witness in each family.
pub(super) fn paths(found: Vec<J>, limit: u64, trace: &mut Trace) -> Result<Paths> {
    let mut out = Paths::default();
    trace.returned_paths += found.len();
    for row in found {
        let family = string(&row[0]).to_string();
        let root = string(&row[1]).to_string();
        if row[2].is_null() {
            ensure!(row[3].is_null(), "excess edge leaked into proof");
            out.incomplete.insert((family, root));
            trace.depth_exceeded += 1;
            continue;
        }
        let key = (family, root, string(&row[2]).into());
        let mut edges = vec![];
        for e in row[3].as_array().context("path")? {
            edges.push(Edge {
                id: string(&e[0]).into(),
                version: e[1].as_i64().context("version")?,
            });
        }
        ensure!(!edges.is_empty() && edges.len() <= limit as usize);
        if row[4].as_bool().context("uncertainty")? {
            out.uncertain.insert(key);
        } else if out.known.get(&key).is_none_or(|old| {
            edges.len() < old.len()
                || edges.len() == old.len()
                    && edges.iter().map(|e| &e.id).lt(old.iter().map(|e| &e.id))
        }) {
            out.known.insert(key, edges);
        }
    }
    Ok(out)
}

fn depth(p: &J) -> Result<u64> {
    let d = p["max_hierarchy_edges"].as_u64().context("depth")?;
    ensure!((1..=16).contains(&d), "invalid traversal depth");
    Ok(d)
}

// AGE parses the Cypher string as a SQL constant. Only validated fixture
// identifiers and bounded integers are interpolated into those templates.
pub(super) fn code(value: &str) -> Result<&str> {
    ensure!(
        !value.is_empty()
            && value
                .chars()
                .all(|c| c.is_alphanumeric() || ":@-._ ".contains(c)),
        "invalid fixture ID"
    );
    Ok(value)
}

fn age_proof(subject: &str, k: i32) -> Result<String> {
    let subject = code(subject)?;
    age_chain(&format!("(t:Term {{code:'{subject}'}})"), "", k)
}

pub(super) fn age_chain(start: &str, filter: &str, k: i32) -> Result<String> {
    Ok(format!(
        r#"WITH matches AS MATERIALIZED (SELECT c.x::text::jsonb AS ids
      FROM cypher('deszo',$cy$MATCH {start}{chain}{filter}
        AND a.pos<={k} AND o.pos<={k} RETURN [a.code,o.code,e.code,v.code,s.code]$cy$) AS c(x agtype))
      SELECT a.doc,o.doc,e.doc,v.doc,s.doc FROM matches
      JOIN kg01.assertions a ON a.id=(ids->>0)
      JOIN kg01.observations o ON o.id=(ids->>1) AND o.assertion=a.id
      JOIN kg01.evidence e ON e.id=(ids->>2) AND e.id=o.evidence_id
      JOIN kg01.versions v ON v.id=(ids->>3) AND v.id=e.version_id
      JOIN kg01.sources s ON s.id=(ids->>4) AND s.id=v.source
      WHERE NOT EXISTS (SELECT 1 FROM kg01.events x WHERE x.assertion=a.id AND (x.doc->>'at')::int<={k}
        AND x.doc->>'access'='public_fixture' AND (x.doc->>'kind'='retracted' OR
        (x.doc->>'effective')::timestamptz<to_timestamp($1::bigint)))
      ORDER BY a.id,o.doc->>'check_id'"#,
        chain = super::ARCHIVE_PROOF
    ))
}

fn age_paths(root: &str, limit: u64, k: i32) -> Result<String> {
    let root = code(root)?;
    age_traversal(&format!("(a:Term {{code:'{root}'}})"), "", limit, k)
}
pub(super) fn age_traversal(start: &str, filter: &str, limit: u64, k: i32) -> Result<String> {
    let lookahead = limit + 1;
    Ok(format!(
        r#"WITH candidates AS MATERIALIZED (
      SELECT r.x::text::jsonb AS path FROM cypher('deszo',$cy$
      MATCH p={start}-[:Arc*1..{lookahead} {{acl:'public_fixture',scope:'D0',eligible:true}}]->(b:Term){filter}
      RETURN [e IN relationships(p) | properties(e)]$cy$) AS r(x agtype)
    )
    SELECT jsonb_build_array(
        CASE WHEN path->0->>'kind'='subproperty_of' THEN 'predicate' ELSE 'class' END,
        path->0->>'src',
        CASE WHEN jsonb_array_length(path)<={limit} THEN path->-1->>'dst' END,
        CASE WHEN jsonb_array_length(path)<={limit} THEN steps.witness END,steps.uncertain)
    FROM candidates CROSS JOIN LATERAL (
        SELECT jsonb_agg(jsonb_build_array(e->>'code',e->'version') ORDER BY i) AS witness,
          bool_or((e->>'unknown')::boolean OR (e->>'certain_start')::bigint>$1::bigint OR
                    (e->>'certain_end')::bigint<$2::bigint) AS uncertain
        FROM jsonb_array_elements(path) WITH ORDINALITY AS t(e,i)
        HAVING count(DISTINCT e->>'dst')=count(*) AND bool_and(e->>'dst'<>path->0->>'src'
          AND (e->>'pos')::int<={k} AND (e->>'earliest')::bigint<$2::bigint AND (e->>'latest')::bigint>$1::bigint
          AND (i=1 OR e->>'kind'=CASE WHEN path->0->>'kind'='subproperty_of' THEN 'subproperty_of' ELSE 'subclass_of' END))
    ) steps"#
    ))
}

pub(super) fn pg(db: &mut Age, q: &J, p: &J, trace: &mut Trace, explain: bool) -> Result<Slice> {
    let k = q["snapshot"].as_i64().context("snapshot")? as i32;
    let limit = depth(p)?;
    let subject = string(&q["subject_id"]);
    let (lo, hi) = proof::window(q)?;
    let mut tx =
        db.0.build_transaction()
            .read_only(true)
            .isolation_level(postgres::IsolationLevel::RepeatableRead)
            .start()?;
    let marker = format!("K{k}");
    let seal=tx.query_one(r#"SELECT EXISTS(SELECT 1 FROM journal WHERE position=$1),
        (SELECT properties::text::jsonb->>'policy' FROM deszo."Snapshot" WHERE properties::text::jsonb->>'code'=$2),
        EXISTS(SELECT 1 FROM entities WHERE id=$3 AND doc->>'kind'='company')"#,&[&k,&marker,&subject])?;
    trace.queries += 1;
    ensure!(seal.get::<_, bool>(0), "no journal position");
    let version: Option<String> = seal.get(1);
    if version.is_none() || q["projection"].as_i64().is_some_and(|v| v < i64::from(k)) {
        trace.fallback += 1;
        let result = store::read(&mut tx, q, p, true)?;
        tx.commit()?;
        return Ok(result);
    }
    ensure!(version == Some(hash(p)), "policy mismatch");
    let query = age_proof(subject, k)?;
    if explain && trace.plans["proof"].is_null() {
        trace.record(
            "proof",
            &query,
            tx.query_one(&format!("EXPLAIN (FORMAT JSON) {query}"), &[&hi])?
                .get(0),
        );
    }
    let rows: Vec<_> = tx
        .query(&query, &[&hi])?
        .iter()
        .map(|r| Observation {
            assertion: r.get(0),
            obs: r.get(1),
            evidence: r.get(2),
            version: r.get(3),
            source: r.get(4),
        })
        .collect();
    let mut aux = |name: &str| -> Result<Vec<J>> {
        Ok(tx
            .query(
                &format!(
                    "SELECT doc FROM {name} WHERE subject=$1 AND doc->>'access'='public_fixture'
          AND (doc->>'at')::int<=$2 ORDER BY doc->>'finished' DESC,id"
                ),
                &[&subject, &k],
            )?
            .iter()
            .map(|r| r.get(0))
            .collect())
    };
    let attempts = aux("attempts")?;
    let certificates = aux("certificates")?;
    trace.queries += 3;
    let mut found = vec![];
    for root in roots(&rows, q, p, true) {
        let sql = age_paths(&root, limit, k)?;
        if explain && trace.plans["paths"].is_null() {
            trace.record(
                "paths",
                &sql,
                tx.query_one(&format!("EXPLAIN (FORMAT JSON) {sql}"), &[&lo, &hi])?
                    .get(0),
            );
        }
        found.extend(
            tx.query(&sql, &[&lo, &hi])
                .with_context(|| sql.clone())?
                .iter()
                .map(|r| r.get::<_, J>(0)),
        );
        trace.roots += 1;
        trace.queries += 1;
    }
    tx.commit()?;
    Ok(Slice {
        known: seal.get(2),
        rows,
        attempts,
        certificates,
        paths: paths(found, limit, trace)?,
    })
}

pub(super) const NEO_PROOF:&str="MATCH (t:Term {code:$subject})<-[:About]-(a:Assertion)<-[:Observed]-(o:Observation)-[:BasedOn]->(e:Evidence)-[:InVersion]->(v:Version)-[:FromSource]->(s:Source)
    WHERE a.acl=$acl AND s.acl=$acl AND a.pos<=$k AND o.pos<=$k
    AND NOT EXISTS { MATCH (x:Event)-[:Changes]->(a) WHERE x.pos<=$k AND x.acl=$acl AND
                        (x.kind='retracted' OR x.effective<$hi) }
    RETURN [a.doc,o.doc,e.doc,v.doc,s.doc]";

pub(super) fn neo_paths(limit: u64) -> String {
    let lookahead = limit + 1;
    format!("UNWIND $roots AS root MATCH p=(a:Term {{code:root}})-[:Arc*1..{lookahead} {{acl:$acl,scope:'D0',eligible:true}}]->(b:Term)
    WHERE all(n IN nodes(p) WHERE single(v IN nodes(p) WHERE n=v))
      AND all(e IN relationships(p) WHERE e.pos<=$k AND e.earliest<$hi AND e.latest>$lo)
    WITH a,b,relationships(p) AS rels
    WHERE all(e IN tail(rels) WHERE e.kind=CASE WHEN head(rels).kind='subproperty_of' THEN 'subproperty_of' ELSE 'subclass_of' END)
    RETURN [CASE WHEN head(rels).kind='subproperty_of' THEN 'predicate' ELSE 'class' END,a.code,
        CASE WHEN size(rels)<={limit} THEN b.code END,
        CASE WHEN size(rels)<={limit} THEN [e IN rels | [e.code,e.version]] END,
        any(e IN rels WHERE e.unknown OR e.certain_start>$lo OR e.certain_end<$hi)]")
}

pub(super) fn neo(db: &mut Neo, q: &J, p: &J, trace: &mut Trace, explain: bool) -> Result<Slice> {
    let limit = depth(p)?;
    let (lo, hi) = proof::window(q)?;
    let k = q["snapshot"].as_i64().context("snapshot")?;
    let mut params = json!({"subject":q["subject_id"],"k":k,"lo":lo,"hi":hi,"acl":q["access"],"marker":format!("K{k}")});
    let read = |db: &mut Neo, text: &str, params: &J, plan: bool| {
        db.send(json!({"plan":plan,
        "statements":[{"text":if plan {format!("EXPLAIN {text}")} else {text.to_string()},"params":params}]}))
    };
    let marker = read(
        db,
        "MATCH (s:Snapshot {code:$marker}) OPTIONAL MATCH (t:Term {code:$subject}) RETURN [s.policy,coalesce(t.kind='company',false)]",
        &params,
        false,
    )?;
    ensure!(
        marker[0][0] == hash(p),
        "missing snapshot or policy mismatch"
    );
    let known = marker[0][1].as_bool().context("company")?;
    if explain && trace.plans["proof"].is_null() {
        trace.record(
            "proof",
            NEO_PROOF,
            json!({"params":params,"plan":read(db,NEO_PROOF,&params,true)?}),
        );
    }
    let data = read(db, NEO_PROOF, &params, false)?;
    let parse = |v: &J| -> Result<J> { Ok(serde_json::from_str(string(v))?) };
    let mut rows = vec![];
    for r in data.as_array().context("proof rows")? {
        rows.push(Observation {
            assertion: parse(&r[0])?,
            obs: parse(&r[1])?,
            evidence: parse(&r[2])?,
            version: parse(&r[3])?,
            source: parse(&r[4])?,
        });
    }
    rows.sort_by(|a, b| {
        (string(&a.assertion["id"]), string(&a.obs["check_id"]))
            .cmp(&(string(&b.assertion["id"]), string(&b.obs["check_id"])))
    });
    let mut aux = |label: &str| -> Result<Vec<J>> {
        let data = read(
            db,
            &format!(
                "MATCH (n:{label} {{subject:$subject,acl:$acl}}) WHERE n.pos<=$k RETURN n.doc"
            ),
            &params,
            false,
        )?;
        let mut docs = data
            .as_array()
            .context("aux")?
            .iter()
            .map(parse)
            .collect::<Result<Vec<_>>>()?;
        docs.sort_by(|a, b| {
            b["finished"]
                .as_str()
                .cmp(&a["finished"].as_str())
                .then_with(|| string(&a["id"]).cmp(string(&b["id"])))
        });
        Ok(docs)
    };
    let attempts = aux("Attempt")?;
    let certificates = aux("Certificate")?;
    trace.queries += 4;
    let roots = roots(&rows, q, p, true);
    trace.roots += roots.len();
    let mut found = vec![];
    if !roots.is_empty() {
        params["roots"] = json!(roots);
        let text = neo_paths(limit);
        if explain && trace.plans["paths"].is_null() {
            trace.record(
                "paths",
                &text,
                json!({"params":params,"plan":read(db,&text,&params,true)?}),
            );
        }
        trace.queries += 1;
        found = serde_json::from_value(read(db, &text, &params, false)?)?;
    }
    Ok(Slice {
        known,
        rows,
        attempts,
        certificates,
        paths: paths(found, limit, trace)?,
    })
}

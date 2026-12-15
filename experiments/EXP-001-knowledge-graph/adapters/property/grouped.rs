//! Scoped multi-subject reads for the immutable D2 K2 snapshot.
use super::{Engine, age::Age, bench::CACHED, native, neo::Neo, stream};
use crate::{J, assess, hash, json, proof, search, store, string};
use anyhow::{Context, Result, bail, ensure};
use kg_core::{
    bench::{emit, measure},
    model::{Observation, Paths, Slice, roots},
};
use postgres::{Client, Transaction, types::ToSql};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::stdin,
    time::Instant,
};

const PAGE: usize = 100;
const INDEX: &str = r#"CREATE INDEX d2_term_code ON deszo."Term"
 ((ag_catalog.agtype_access_operator(VARIADIC ARRAY[properties, '"code"'::agtype])));
 ANALYZE deszo."Term""#;

enum Db {
    Pg(Client, bool, bool),
    Graph(Age),
    Neo(Neo),
}
impl Db {
    fn connect(arm: &str) -> Result<Self> {
        Ok(match arm {
            "B1-TB" | "B1-C-TB" | "B1-F-TB" | "B1-FC-TB" => Self::Pg(
                store::connect()?,
                matches!(arm, "B1-C-TB" | "B1-FC-TB"),
                arm.starts_with("B1-F"),
            ),
            "B2-U" | "B2-TB" => Self::Graph(Age::connect(false)?),
            "B3-TB" => Self::Neo(Neo::connect(false)?),
            _ => bail!("unknown D2 reader"),
        })
    }
}

fn plan(tx: &mut Transaction, sql: &str, params: &[&(dyn ToSql + Sync)]) -> Result<J> {
    let output: J = tx
        .query_one(
            &format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {sql}"),
            params,
        )?
        .get(0);
    Ok(json!({"query":sql,"plan":output}))
}
fn selector(alias: &str, ids: &[String]) -> Result<String> {
    ensure!(!ids.is_empty());
    let names = ids
        .iter()
        .map(|v| Ok(format!("'{}'", native::code(v)?)))
        .collect::<Result<Vec<_>>>()?;
    Ok(if ids.len() == 1 {
        format!("{alias}.code={}", names[0])
    } else {
        format!("{alias}.code IN [{}]", names.join(","))
    })
}

fn blank() -> Slice {
    Slice {
        known: false,
        rows: vec![],
        attempts: vec![],
        certificates: vec![],
        paths: Paths::default(),
    }
}
type Pages = BTreeMap<String, Slice>;

fn sql_page(
    tx: &mut Transaction,
    age: bool,
    filter: Option<&J>,
    ids: &[String],
    hi: i64,
    p: &J,
    mut plans: Option<&mut J>,
) -> Result<Pages> {
    let mut page: Pages = ids.iter().map(|id| (id.clone(), blank())).collect();
    let label = "public_fixture";
    let marked = tx
        .query_opt("SELECT 1 FROM journal WHERE position=2", &[])?
        .is_some();
    ensure!(marked);
    if age {
        let seal: String = tx
            .query_one(
                r#"SELECT properties::text::jsonb->>'policy' FROM deszo."Snapshot"
            WHERE properties::text::jsonb->>'code'='K2'"#,
                &[],
            )?
            .get(0);
        ensure!(seal == hash(p));
    }
    for row in tx.query(
        "SELECT id FROM entities WHERE id=ANY($1::text[]) AND doc->>'kind'='company'",
        &[&ids],
    )? {
        page.get_mut(row.get::<_, &str>(0)).context("entity")?.known = true;
    }
    let sql = if age {
        native::age_chain("(t:Term)", &format!(" AND {}", selector("t", ids)?), 2)?
    } else {
        let base = store::READ.replace("a.subject=$1", "a.subject=ANY($1::text[])");
        if filter.is_some() {
            // Select possible facts before the expensive evidence joins. Keep both
            // polarities, uncertain dates and stale observations for the P1 guard.
            format!("WITH eligible AS MATERIALIZED (
              SELECT id,subject,doc FROM assertions
              WHERE subject=ANY($1::text[]) AND doc#>>'{{body,qualifiers,scope}}'=$5
              AND doc#>>'{{body,modality}}'=$6 AND doc#>>'{{body,access_scope}}'=$2
              AND (doc->>'at')::int<=$3
              AND ((doc#>>'{{body,valid_time,from,from}}')::timestamptz >= to_timestamp($4::bigint)) IS NOT TRUE
              AND ((doc#>>'{{body,valid_time,to,to}}')::timestamptz <= to_timestamp($4::bigint)) IS NOT TRUE
            ) {}",base.replace("FROM assertions a","FROM eligible a"))
        } else {
            base
        }
    };
    let scope = filter.map(|q| string(&q["scope"])).unwrap_or_default();
    let modality = string(&p["default_modality"]);
    let params: &[&(dyn ToSql + Sync)] = if age {
        &[&hi]
    } else if filter.is_some() {
        &[&ids, &label, &2i32, &hi, &scope, &modality]
    } else {
        &[&ids, &label, &2i32, &hi]
    };
    if let Some(out) = plans.as_mut() {
        out["proof"] = plan(tx, &sql, params)?;
    }
    for r in tx.query(&sql, params)? {
        let o = Observation {
            assertion: r.get(0),
            obs: r.get(1),
            evidence: r.get(2),
            version: r.get(3),
            source: r.get(4),
        };
        page.get_mut(string(&o.assertion["body"]["subject_id"]))
            .context("outside company set")?
            .rows
            .push(o);
    }
    for name in ["attempts", "certificates"] {
        let aux=format!("SELECT subject,doc FROM {name} WHERE subject=ANY($1::text[]) AND doc->>'access'='public_fixture'
            AND (doc->>'at')::int<=2 ORDER BY doc->>'finished' DESC,id");
        for r in tx.query(&aux, &[&ids])? {
            let s = page
                .get_mut(r.get::<_, &str>(0))
                .context("outside company set")?;
            if name == "attempts" {
                s.attempts.push(r.get(1))
            } else {
                s.certificates.push(r.get(1))
            }
        }
    }
    Ok(page)
}
fn cypher(db: &mut Neo, query: &str, params: &J, explain: bool) -> Result<J> {
    db.send(json!({"plan":explain,"statements":[{"text":if explain{format!("EXPLAIN {query}")}else{query.to_owned()},"params":params}]}))
}
fn neo_page(
    db: &mut Neo,
    ids: &[String],
    params: &J,
    p: &J,
    plans: Option<&mut J>,
) -> Result<Pages> {
    let mut page = Pages::new();
    let markers = cypher(
        db,
        "MATCH (s:Snapshot {code:'K2'}) UNWIND $ids AS id OPTIONAL MATCH (t:Term {code:id}) RETURN [id,s.policy,coalesce(t.kind='company',false)]",
        params,
        false,
    )?;
    let expected = hash(p);
    for r in markers.as_array().context("markers")? {
        ensure!(r[1] == expected);
        let mut s = blank();
        s.known = r[2] == true;
        page.insert(string(&r[0]).to_owned(), s);
    }
    ensure!(page.len() == ids.len());
    let sql = format!(
        "UNWIND $ids AS code {}",
        native::NEO_PROOF.replace("$subject", "code")
    );
    if let Some(out) = plans {
        out["proof"] = json!({"query":sql,"plan":cypher(db,&sql,params,true)?});
    }
    let parse = |v: &J| -> Result<J> { Ok(serde_json::from_str(string(v))?) };
    for r in cypher(db, &sql, params, false)?
        .as_array()
        .context("proof")?
    {
        let o = Observation {
            assertion: parse(&r[0])?,
            obs: parse(&r[1])?,
            evidence: parse(&r[2])?,
            version: parse(&r[3])?,
            source: parse(&r[4])?,
        };
        page.get_mut(string(&o.assertion["body"]["subject_id"]))
            .context("outside batch")?
            .rows
            .push(o);
    }
    for label in ["Attempt", "Certificate"] {
        let text = format!(
            "MATCH (n:{label}) WHERE n.subject IN $ids AND n.acl=$acl AND n.pos<=$k RETURN n.doc"
        );
        for r in cypher(db, &text, params, false)?
            .as_array()
            .context("aux")?
        {
            let d = parse(r)?;
            let s = page.get_mut(string(&d["subject"])).context("aux subject")?;
            if label == "Attempt" {
                s.attempts.push(d)
            } else {
                s.certificates.push(d)
            }
        }
    }
    for s in page.values_mut() {
        s.rows.sort_by(|a, b| {
            (string(&a.assertion["id"]), string(&a.obs["check_id"]))
                .cmp(&(string(&b.assertion["id"]), string(&b.obs["check_id"])))
        });
        for rows in [&mut s.attempts, &mut s.certificates] {
            rows.sort_by(|a, b| {
                b["finished"]
                    .as_str()
                    .cmp(&a["finished"].as_str())
                    .then_with(|| string(&a["id"]).cmp(string(&b["id"])))
            });
        }
    }
    Ok(page)
}

fn sql_paths(
    tx: &mut Transaction,
    age: bool,
    closure: bool,
    rs: &[String],
    q: &J,
    depth: i32,
    plans: Option<&mut J>,
) -> Result<Paths> {
    let (lo, hi) = proof::window(q)?;
    if age {
        let sql = native::age_traversal(
            "(a:Term)",
            &format!(" WHERE {}", selector("a", rs)?),
            depth as u64,
            2,
        )?;
        if let Some(out) = plans {
            out["paths"] = plan(tx, &sql, &[&lo, &hi])?;
        }
        let rows = tx
            .query(&sql, &[&lo, &hi])?
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        native::paths(rows, depth as u64, &mut native::Trace::default())
    } else {
        let sql = if closure { CACHED } else { store::PATHS };
        let acl = string(&q["access"]);
        let at = string(&q["as_of"]);
        let until = None::<&str>;
        let args: &[&(dyn ToSql + Sync)] = &[&acl, &2i32, &depth, &rs, &at, &until];
        if let Some(out) = plans {
            out["paths"] = plan(tx, sql, args)?;
        }
        store::decode_paths(tx.query(sql, args)?, rs, depth)
    }
}

fn restricted(all: &Paths, own: &[String]) -> Paths {
    let mut out = Paths::default();
    for (k, v) in &all.known {
        if own.contains(&k.1) {
            out.known.insert(k.clone(), v.clone());
        }
    }
    out.uncertain
        .extend(all.uncertain.iter().filter(|k| own.contains(&k.1)).cloned());
    out.incomplete.extend(
        all.incomplete
            .iter()
            .filter(|k| own.contains(&k.1))
            .cloned(),
    );
    out
}

fn grouped(db: &mut Db, qs: &[J], p: &J, mut plans: Option<&mut J>) -> Result<(Vec<J>, J)> {
    ensure!(!qs.is_empty());
    let q = &qs[0];
    let (lo, hi) = proof::window(q)?;
    let depth = p["max_hierarchy_edges"].as_i64().context("depth")? as i32;
    ensure!((1..=16).contains(&depth) && p["access_scope"] == "public_fixture");
    let mut ids = BTreeSet::new();
    for item in qs {
        ensure!(
            item["access"] == p["access_scope"]
                && item["snapshot"] == 2
                && item["as_of"] == p["as_of"]
                && item["historical"].is_null()
                && item["timeout_ms"].is_null()
                && item["projection"].is_null()
                && item["scope"] == q["scope"]
                && ids.insert(string(&item["subject_id"])),
            "incompatible D2 batch"
        );
    }
    let mut visited = BTreeSet::new();
    let mut all = Paths::default();
    let (mut occurrences, mut proof_rows, mut traversals) = (0, 0, 0);
    let mut answers = vec![];
    for part in qs.chunks(PAGE) {
        let subjects: Vec<_> = part
            .iter()
            .map(|q| string(&q["subject_id"]).to_owned())
            .collect();
        let mut params = json!({"ids":subjects,"k":2,"lo":lo,"hi":hi,"acl":p["access_scope"]});
        let age = matches!(db, Db::Graph(_));
        let cache = matches!(db, Db::Pg(_, true, _));
        let filter = matches!(db, Db::Pg(_, _, true)).then_some(q);
        let (mut tx, mut neo) = match db {
            Db::Pg(client, _, _) | Db::Graph(Age(client)) => (
                Some(
                    client
                        .build_transaction()
                        .isolation_level(postgres::IsolationLevel::RepeatableRead)
                        .read_only(true)
                        .start()?,
                ),
                None,
            ),
            Db::Neo(d) => (None, Some(d)),
        };
        let mut page = if let Some(pg) = tx.as_mut() {
            sql_page(pg, age, filter, &subjects, hi, p, plans.as_deref_mut())?
        } else {
            let neo = neo.as_deref_mut().unwrap();
            neo_page(neo, &subjects, &params, p, plans.as_deref_mut())?
        };
        let mut missing = BTreeSet::new();
        let mut owned = vec![];
        for item in part {
            let rows = &page[string(&item["subject_id"])].rows;
            proof_rows += rows.len();
            let own = roots(rows, item, p, true);
            occurrences += own.len();
            for key in &own {
                if visited.insert(key.clone()) {
                    missing.insert(key.clone());
                }
            }
            owned.push(own);
        }
        let fresh: Vec<_> = missing.into_iter().collect();
        if !fresh.is_empty() {
            traversals += 1;
            let paths = if let Some(pg) = tx.as_mut() {
                sql_paths(pg, age, cache, &fresh, q, depth, plans.as_deref_mut())?
            } else {
                let neo = neo.as_deref_mut().unwrap();
                let text = native::neo_paths(depth as u64);
                params["roots"] = json!(fresh);
                if let Some(out) = plans.as_mut() {
                    out["paths"] = json!({"query":text,"plan":cypher(neo,&text,&params,true)?});
                }
                let rows = serde_json::from_value(cypher(neo, &text, &params, false)?)?;
                native::paths(rows, depth as u64, &mut native::Trace::default())?
            };
            ensure!(paths.known.keys().all(|key| fresh.contains(&key.1)));
            all.known.extend(paths.known);
            all.uncertain.extend(paths.uncertain);
            all.incomplete.extend(paths.incomplete);
        }
        if let Some(pg) = tx {
            pg.commit()?;
        }
        for (item, own) in part.iter().zip(owned) {
            let mut s = page
                .remove(string(&item["subject_id"]))
                .context("company not returned")?;
            s.paths = restricted(&all, &own);
            answers.push(search::finish(
                assess::evaluate(item, p, &s, true)?,
                item,
                p,
                &s.attempts,
            )?);
        }
    }
    Ok((
        answers,
        json!({"occurrences":occurrences,"unique":visited.len(),"path_queries":traversals,"proof_rows":proof_rows,"pages":qs.len().div_ceil(PAGE)}),
    ))
}

// Q05 uses a fixed ten-company manifest and the same ordered edge IDs in all engines.
// The D2 branching slice has no private or retracted supply relationships.
fn suppliers(db: &mut Db) -> Result<J> {
    let ids: Vec<_> = (1..=10).map(|v| format!("company:C{v}")).collect();
    let cy=format!("MATCH (x:Term)<-[:About]-(a:Assertion)-[:RefersTo]->(y:Term)<-[:About]-(b:Assertion)-[:RefersTo]->(z:Term)
        WHERE {} AND a.verb='supplies@1' AND b.verb='supplies@1' AND a.acl='public_fixture' AND b.acl='public_fixture'
        AND a.pos<=2 AND b.pos<=2 AND x.code<>z.code RETURN [x.code,a.code,y.code,b.code,z.code]",selector("x",&ids)?);
    let sql="SELECT jsonb_build_array(a.subject,a.id,b.subject,b.id,b.entity_object)
        FROM assertions a JOIN assertions b ON a.entity_object=b.subject WHERE a.subject=ANY($1::text[])
        AND a.predicate='supplies@1' AND b.predicate='supplies@1' AND a.subject<>b.entity_object
        AND a.doc#>>'{body,access_scope}'='public_fixture' AND b.doc#>>'{body,access_scope}'='public_fixture'
        AND (a.doc->>'at')::int<=2 AND (b.doc->>'at')::int<=2";
    let mut times = vec![];
    let mut paths = J::Null;
    for _ in 0..4 {
        let start = Instant::now();
        let mut rows: Vec<J> = match db {
            Db::Pg(pg, _, _) => pg
                .query(sql, &[&ids])?
                .into_iter()
                .map(|r| r.get(0))
                .collect(),
            Db::Graph(g) => g.cypher(&cy)?,
            Db::Neo(n) => n.cypher(&cy)?,
        };
        rows.sort_by_cached_key(J::to_string);
        let result = J::Array(rows);
        times.push(start.elapsed().as_micros());
        if paths.is_null() {
            paths = result;
        } else {
            ensure!(paths == result);
        }
    }
    Ok(json!({"paths":paths,"warmup_us":times[0],"elapsed_us":times[1..].to_vec()}))
}

pub(crate) fn run() -> Result<()> {
    ensure!(std::env::var("KG_EPHEMERAL").as_deref() == Ok("D0"));
    let args: Vec<_> = std::env::args().collect();
    ensure!(args.len() == 4);
    let arm = args[2].as_str();
    if args[3] == "load" {
        return stream::run(arm);
    }
    if args[3] == "refresh" {
        ensure!(arm == "B1-C");
        return refresh();
    }
    ensure!(args[3] == "read");
    let spec: J = serde_json::from_reader(stdin().lock())?;
    let p = &spec["policy"];
    let c = spec["concurrency"].as_u64().context("concurrency")? as usize;
    ensure!(c == 1 || (matches!(c, 4 | 8) && arm.starts_with("B1")));
    let mut readers = (0..c)
        .map(|_| Db::connect(arm))
        .collect::<Result<Vec<_>>>()?;
    if let Db::Graph(g) = &mut readers[0] {
        let exists: bool =
            g.0.query_one("SELECT to_regclass('deszo.d2_term_code') IS NOT NULL", &[])?
                .get(0);
        ensure!(!exists || arm == "B2-TB");
        if arm == "B2-TB" && !exists {
            let start = Instant::now();
            g.0.batch_execute(INDEX)?;
            let us = start.elapsed().as_micros();
            let bytes: i64 =
                g.0.query_one("SELECT pg_relation_size('deszo.d2_term_code')", &[])?
                    .get(0);
            emit(json!({"event":"index","elapsed_us":us,"bytes":bytes,"sql":INDEX}))?;
        }
    }
    let mut traces = vec![];
    measure(&spec, |qs| {
        ensure!(qs.len() % c == 0);
        let start = Instant::now();
        let call = |d: &mut Db, part: &[J]| -> Result<_> {
            let (answers, mut trace) = grouped(d, part, p, None)?;
            trace["completion_us"] = json!(start.elapsed().as_micros());
            Ok((answers, trace))
        };
        let results = if c == 1 {
            vec![call(&mut readers[0], qs)?]
        } else {
            // Start the clock before dispatch and keep the original request order.
            std::thread::scope(|scope| {
                let jobs: Vec<_> = readers
                    .iter_mut()
                    .zip(qs.chunks(qs.len() / c))
                    .map(|(d, part)| scope.spawn(move || call(d, part)))
                    .collect();
                jobs.into_iter()
                    .map(|j| j.join().expect("reader"))
                    .collect::<Result<Vec<_>>>()
            })?
        };
        let (parts, details): (Vec<_>, Vec<_>) = results.into_iter().unzip();
        traces.push(details);
        Ok(parts.into_iter().flatten().collect())
    })?;
    let mut plans = json!({});
    let first = &spec["queries"].as_array().unwrap()[..1];
    grouped(&mut readers[0], first, p, Some(&mut plans))?;
    if spec["profile"] == "screen" {
        let mut page_plan = json!({});
        let page = &spec["queries"].as_array().unwrap()
            [..PAGE.min(spec["queries"].as_array().unwrap().len())];
        grouped(&mut readers[0], page, p, Some(&mut page_plan))?;
        plans["page"] = page_plan;
    }
    let supplier = if spec["branched"] == true && c == 1 && spec["profile"] == "screen" {
        suppliers(&mut readers[0])?
    } else {
        J::Null
    };
    if let Db::Neo(n) = &mut readers[0] {
        n.finish()?;
    }
    emit(json!({"event":"plans","plans":plans,"traces":traces,"supply":supplier}))
}

// Isolate each proposed ontology update in a transaction starting at the same K2.
// Build a new snapshot, compare both directions with the live recursive query,
// then roll back. The measured time does not include verification or commit.
fn refresh() -> Result<()> {
    let spec: J = serde_json::from_reader(stdin().lock())?;
    let p = &spec["policy"];
    let mut db = store::connect()?;
    let old: i64 = db
        .query_one("SELECT count(*) FROM closure WHERE snapshot=2", &[])?
        .get(0);
    ensure!(old > 0);
    for changes in spec["changes"].as_array().context("updates")? {
        for trial in 0..spec["repeats"].as_u64().context("repeats")? {
            let mut tx = db.transaction()?;
            let start = Instant::now();
            store::insert(&mut tx, "relations", changes)?;
            let result = super::bench::materialize(&mut tx, p, 3)?;
            let total = start.elapsed().as_micros();
            let roots: Vec<String> = tx
                .query("SELECT DISTINCT src FROM relations", &[])?
                .iter()
                .map(|r| r.get(0))
                .collect();
            let sql = format!(
                "WITH live AS ({}), cached AS ({}) SELECT count(*) FROM
                 ((SELECT * FROM live EXCEPT ALL SELECT * FROM cached) UNION ALL
                  (SELECT * FROM cached EXCEPT ALL SELECT * FROM live)) d",
                store::PATHS,
                CACHED
            );
            let n: i64 = tx
                .query_one(
                    &sql,
                    &[
                        &string(&p["access_scope"]),
                        &3i32,
                        &(p["max_hierarchy_edges"].as_i64().unwrap() as i32),
                        &roots,
                        &string(&p["as_of"]),
                        &None::<&str>,
                    ],
                )?
                .get(0);
            ensure!(n == 0);
            tx.rollback()?;
            let preserved: i64 = db
                .query_one("SELECT count(*) FROM closure WHERE snapshot>=2", &[])?
                .get(0);
            ensure!(preserved == old);
            emit(
                json!({"event":"refresh","edges":changes.as_array().unwrap().len(),"trial":trial,"before":old,"details":result,"write_build_us":total,"difference":n}),
            )?;
        }
    }
    Ok(())
}

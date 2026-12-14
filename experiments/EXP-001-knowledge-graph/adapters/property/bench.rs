//! KG-05 uses the existing proof readers and a frozen, per-snapshot SQL closure.
use super::{ARCS, Engine, PROOF, age::Age, inspect, native, neo::Neo, projection, read};
use crate::{J, assess, json, proof, search, store, string};
use anyhow::{Result, bail, ensure};
use kg_core::bench::{emit, load, measure, resources};
use postgres::{Client, Transaction};
use std::{io::stdin, time::Instant};

// The closure is built from the same recursive query, for *all* candidate roots.
// It is private to this run with one pinned policy, scope, depth and point in time.
pub(super) const CACHED: &str = "SELECT family,src,dst,path,versions,uncertain FROM kg01.closure
 WHERE scope=$1 AND snapshot=$2 AND depth=$3 AND src=ANY($4::text[])
 AND instant=$5 AND $6::text IS NULL";
pub(super) const CLOSURE: &str =
    "CREATE TABLE kg01.closure(scope text,snapshot integer,depth integer,instant text,
 family text,src text,dst text,path text[],versions bigint[],uncertain boolean);
 CREATE INDEX closure_by_root ON kg01.closure(snapshot,src)";

pub(super) fn materialize(tx: &mut Transaction, p: &J, k: i32) -> Result<J> {
    let start = Instant::now();
    let roots: Vec<String> = tx
        .query("SELECT DISTINCT src FROM relations", &[])?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let sql = format!(
        "INSERT INTO kg01.closure SELECT $1,$2,$3,$5,t.* FROM ({}) t",
        store::PATHS
    );
    let limit = p["max_hierarchy_edges"].as_i64().unwrap() as i32;
    let n = tx.execute(
        &sql,
        &[
            &string(&p["access_scope"]),
            &k,
            &limit,
            &roots,
            &string(&p["as_of"]),
            &None::<&str>,
        ],
    )?;
    Ok(json!({"closure_rows":n,"build_us":start.elapsed().as_micros()}))
}

pub(super) fn space(db: &mut Client) -> Result<J> {
    db.batch_execute("CHECKPOINT")?;
    Ok(db.query_one("SELECT jsonb_build_object(
        'database_bytes',pg_database_size(current_database()),
        'indexes_bytes',sum(pg_indexes_size(c.oid)),
        'graph_bytes',sum(pg_total_relation_size(c.oid)) FILTER (WHERE n.nspname='deszo'),
        'closure_bytes',sum(pg_total_relation_size(c.oid)) FILTER (WHERE n.nspname='kg01' AND c.relname='closure'))
        FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
        WHERE n.nspname IN ('deszo','kg01') AND c.relkind='r'",&[])?.get(0))
}

fn postgres(arm: &str, initial: bool, start: Instant) -> Result<()> {
    let cache = arm == "B1-C";
    let paths = if cache { CACHED } else { store::PATHS };
    let mut db = store::connect()?;
    if initial {
        store::init(&mut db)?;
        db.batch_execute("SET statement_timeout='90s'")?;
        if cache {
            db.batch_execute(CLOSURE)?;
        }
        let init = start.elapsed().as_micros();
        load(|b, k| {
            let mut tx = db.transaction()?;
            for bucket in store::TABLES {
                store::insert(&mut tx, bucket, &b.tables[bucket])?;
            }
            let details = if cache {
                materialize(&mut tx, &b.policy, k)?
            } else {
                J::Null
            };
            store::seal(&mut tx, &b.policy, k)?;
            tx.commit()?;
            db.batch_execute("ANALYZE")?;
            Ok(details)
        })?;
        let usage = resources();
        let mut docs = Age(db);
        let records = projection::rows(&docs.documents()?)?;
        return emit(
            json!({"event":"loaded","init_us":init,"records":records,"usage":usage,"sql":space(&mut docs.0)?}),
        );
    }
    let spec: J = serde_json::from_reader(stdin().lock())?;
    let p = &spec["policy"];
    ensure!(
        spec["queries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|q| q["as_of"] == p["as_of"] && q["historical"].is_null() && q["snapshot"] == 2)
    );
    measure(&spec, |qs| {
        qs.iter()
            .map(|q| {
                let mut tx = db
                    .build_transaction()
                    .read_only(true)
                    .isolation_level(postgres::IsolationLevel::RepeatableRead)
                    .start()?;
                let s = store::read_paths(&mut tx, q, p, true, paths)?;
                let a = search::finish(assess::evaluate(q, p, &s, true)?, q, p, &s.attempts)?;
                tx.commit()?;
                Ok(a)
            })
            .collect()
    })?;
    let q = &spec["queries"][0];
    let scope = string(&q["access"]);
    let limit = p["max_hierarchy_edges"].as_i64().unwrap() as i32;
    let slice = store::read_paths(&mut db, q, p, true, paths)?;
    let roots = kg_core::model::roots(&slice.rows, q, p, true);
    ensure!(!roots.is_empty());
    let proof: J = db
        .query_one(
            &format!("EXPLAIN (FORMAT JSON) {}", store::READ),
            &[
                &string(&q["subject_id"]),
                &scope,
                &2i32,
                &proof::window(q)?.1,
            ],
        )?
        .get(0);
    let traversal: J = db
        .query_one(
            &format!("EXPLAIN (FORMAT JSON) {paths}"),
            &[
                &scope,
                &2i32,
                &limit,
                &roots,
                &string(&q["as_of"]),
                &None::<&str>,
            ],
        )?
        .get(0);
    emit(
        json!({"event":"plans","plans":{"proof":proof,"paths":traversal,"roots":roots,"sql":paths}}),
    )
}

pub(crate) fn run() -> Result<()> {
    ensure!(std::env::var("KG_EPHEMERAL").as_deref() == Ok("D0"));
    let args: Vec<_> = std::env::args().collect();
    ensure!(args.len() == 4 && matches!(args[3].as_str(), "load" | "read"));
    let arm = args[2].as_str();
    let initial = args[3] == "load";
    let start = Instant::now();
    if matches!(arm, "B1" | "B1-C") {
        return postgres(arm, initial, start);
    }
    let mut age;
    let mut neo;
    let db: &mut dyn Engine = match arm {
        "B2-B" | "B2-T" => {
            age = Age::connect(initial)?;
            if initial {
                age.0.batch_execute("SET statement_timeout='90s'")?;
                for (name, _, _) in projection::LINKS {
                    for field in ["start_id", "end_id"] {
                        age.0.batch_execute(&format!(
                            r#"CREATE INDEX ON deszo."{name}"({field})"#
                        ))?;
                    }
                }
            }
            &mut age
        }
        "B3-B" | "B3-T" => {
            neo = Neo::connect(initial)?;
            &mut neo
        }
        _ => bail!("invalid arm"),
    };
    let _ = db.info()?;
    if initial {
        let init = start.elapsed().as_micros();
        let policy = load(|b, k| {
            db.load(&b.tables, &b.policy, k)?;
            Ok(J::Null)
        })?;
        let usage = resources();
        let (_, audit) = inspect(db, 2, &policy)?;
        let sql = if arm.starts_with("B2") {
            space(&mut store::connect()?)?
        } else {
            J::Null
        };
        emit(
            json!({"event":"loaded","init_us":init,"usage":usage,"sql":sql,"records":audit["records"],"projection":audit["projection"]}),
        )?;
    } else {
        let spec: J = serde_json::from_reader(stdin().lock())?;
        let p = &spec["policy"];
        let targeted = arm.ends_with("-T");
        measure(&spec, |qs| {
            if targeted {
                let mut response = native::run(db, p, qs, 2, false)?;
                ensure!(response["trace"]["fallback"] == 0);
                Ok(serde_json::from_value(response["answers"].take())?)
            } else {
                let docs = db.documents()?;
                Ok(read::answers(db, &docs, p, qs, 2)?.0)
            }
        })?;
        let plans = if targeted {
            native::plans(db, &spec["queries"][0], p)?
        } else {
            json!({"proof":db.plan(PROOF)?,"paths":db.plan(ARCS)?})
        };
        emit(json!({"event":"plans","plans":plans}))?;
    }
    db.finish()
}

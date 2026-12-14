//! Single-writer D2 loader. A stage is readable only after its last chunk.
//! No failed or partially published volume is reused.
use super::{
    Engine,
    age::{self, Age},
    bench, inspect,
    neo::Neo,
    projection::Projection,
};
use crate::{Batch, J, json, store, validate};
use anyhow::{Context, Result, bail, ensure};
use kg_core::{
    bench::{emit, resources},
    sha,
};
use postgres::Client;
use std::{
    io::{BufRead, stdin},
    time::Instant,
};

enum Target {
    Pg(Client, bool),
    Age(Age),
    Neo(Neo),
}

pub(super) fn run(engine: &str) -> Result<()> {
    let init = Instant::now();
    let mut db = match engine {
        "B1" | "B1-C" => {
            let mut pg = store::connect()?;
            store::init(&mut pg)?;
            if engine == "B1-C" {
                pg.batch_execute(bench::CLOSURE)?;
            }
            Target::Pg(pg, engine == "B1-C")
        }
        "B2" => {
            let mut age = Age::connect(true)?;
            for (label, _, _) in super::projection::LINKS {
                for field in ["start_id", "end_id"] {
                    age.0
                        .batch_execute(&format!(r#"CREATE INDEX ON deszo."{label}"({field})"#))?;
                }
            }
            Target::Age(age)
        }
        "B3" => Target::Neo(Neo::connect(true)?),
        _ => bail!("unknown engine"),
    };
    let init_us = init.elapsed().as_micros();
    let mut expected = 1;
    let mut policy = J::Null;
    let mut totals = [0i64; 13];
    let mut parts = 0;
    let started = Instant::now();
    for line in stdin().lock().lines() {
        let line = line?;
        ensure!(line.len() <= 32 * 1024 * 1024, "chunk too large");
        let (k, last, b): (i32, bool, Batch) = serde_json::from_str(&line)?;
        ensure!(k == expected && k <= 2 && b.queries.is_empty());
        if policy.is_null() {
            policy = b.policy.clone();
        }
        ensure!(policy == b.policy);
        let at = Instant::now();
        validate(&b)?;
        for (i, bucket) in store::TABLES.iter().enumerate() {
            let rows = b.tables[bucket].as_array().context("bucket")?;
            ensure!(
                rows.iter()
                    .all(|v| v["at"].as_i64().unwrap_or(i64::from(k)) == i64::from(k))
            );
            totals[i] += rows.len() as i64;
        }
        let mut details = J::Null;
        match &mut db {
            Target::Neo(neo) => neo.publish_chunk(&b.tables, &policy, k, last)?,
            Target::Pg(_, _) | Target::Age(_) => {
                let age = matches!(db, Target::Age(_));
                let closure = matches!(db, Target::Pg(_, true));
                let pg = match &mut db {
                    Target::Age(Age(pg)) | Target::Pg(pg, _) => pg,
                    _ => unreachable!(),
                };
                pg.batch_execute("SET statement_timeout='90s'")?;
                let mut tx = pg.transaction()?;
                for name in store::TABLES {
                    if !b.tables[name].as_array().unwrap().is_empty() {
                        store::insert(&mut tx, name, &b.tables[name])?;
                    }
                }
                if age {
                    age::publish_chunk(
                        &mut tx,
                        Projection::new(&b.tables, false),
                        &policy,
                        k,
                        last,
                        true,
                    )?;
                }
                if last {
                    if closure {
                        details = bench::materialize(&mut tx, &policy, k)?;
                    }
                    store::seal(&mut tx, &policy, k)?;
                }
                tx.commit()?;
                if last {
                    pg.batch_execute("ANALYZE")?;
                }
            }
        }
        let us = at.elapsed().as_micros();
        emit(
            json!({"event":"chunk","sequence":parts,"k":k,"last":last,"bytes":line.len(),"sha256":sha(line.as_bytes()),"write_us":us,"details":details,"usage":resources()}),
        )?;
        if last {
            expected += 1;
        }
        parts += 1;
    }
    ensure!(expected == 3);
    let elapsed = started.elapsed().as_micros();
    let usage = resources();
    let mut sql = J::Null;
    let mut audit = J::Null;
    let mut counts = json!({});
    let small = totals[4] <= 10000;
    match &mut db {
        Target::Neo(neo) => {
            if small {
                audit = inspect(neo, 2, &policy)?.1;
                for name in store::TABLES {
                    counts[name] = audit["records"][name]["count"].clone();
                }
            } else {
                // publish_chunk already checks per-document equality and each edge count.
                // Return a bounded histogram instead of reading every stored payload back.
                for name in store::TABLES {
                    counts[name] = json!(0);
                }
                for row in neo.cypher("MATCH (n) WHERE n.bucket IS NOT NULL WITH n.bucket AS bucket, count(*) AS total RETURN [bucket,total]")? {
                    let name=row[0].as_str().context("Neo4j bucket")?;
                    ensure!(store::TABLES.contains(&name));
                    counts[name]=row[1].clone();
                }
            }
            neo.finish()?;
        }
        other => {
            if let Target::Age(age) = other
                && small
            {
                audit = inspect(age, 2, &policy)?.1;
            }
            let pg = match other {
                Target::Age(Age(pg)) | Target::Pg(pg, _) => pg,
                _ => unreachable!(),
            };
            for name in store::TABLES {
                let n: i64 = pg
                    .query_one(&format!("SELECT count(*) FROM kg01.{name}"), &[])?
                    .get(0);
                counts[name] = json!(n);
            }
            sql = bench::space(pg)?;
        }
    }
    for (name, n) in store::TABLES.into_iter().zip(totals) {
        ensure!(counts[name] == n, "count {name}");
    }
    emit(
        json!({"event":"loaded","counts":counts,"sql":sql,"audit":audit,"init_us":init_us,"stream_us":elapsed,"usage":usage,"audit_usage":resources()}),
    )
}

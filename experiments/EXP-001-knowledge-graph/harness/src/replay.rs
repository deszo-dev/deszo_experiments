//! D3: the decision is made before the synthetic response is visible.
//! Each trajectory starts from the same registry, isolated by rollback.
use crate::{Batch, J, assess, hash, json, search, store, string, validate};
use anyhow::{Context, Result, ensure};
use kg_core::bench::{emit, resources};
use postgres::Transaction;
use std::{collections::BTreeMap, io::stdin, time::Instant};

fn exact_key(q: &J) -> String {
    let mut key = q.clone();
    // Snapshot/requirement IDs are unique for every invocation. The search
    // version is checked by the negative-attempt guard, not as a text field.
    for k in ["snapshot", "id", "versions"] {
        key.as_object_mut().unwrap().remove(k);
    }
    hash(&key)
}

fn apply(
    tx: &mut Transaction<'_>,
    incoming: &J,
    state: &mut J,
    seen: &mut BTreeMap<String, J>,
    labels: &mut BTreeMap<String, (String, String)>,
    q: &J,
    k: i32,
) -> Result<()> {
    let descriptor = (exact_key(q), string(&q["query"]).to_owned());
    for table in store::TABLES {
        let Some(rows) = incoming[table].as_array() else {
            continue;
        };
        let mut added = vec![];
        for row in rows {
            let id = string(&row["id"]).to_owned();
            if table == "assertions" {
                if let Some(body) = seen.get(&id) {
                    ensure!(*body == row["body"]);
                    continue;
                }
                seen.insert(id.clone(), row["body"].clone());
            }
            if matches!(table, "attempts" | "observations" | "assertions") {
                ensure!(row["at"] == k);
                if table != "assertions" {
                    ensure!(labels.insert(id, descriptor.clone()).is_none());
                }
            }
            added.push(row.clone());
        }
        if !added.is_empty() {
            store::insert(tx, table, &json!(added))?;
            state[table].as_array_mut().unwrap().extend(added);
        }
    }
    Ok(())
}

fn trajectory(
    tx: &mut Transaction<'_>,
    input: &J,
    scenario: &J,
    arm: &str,
    trial: i32,
) -> Result<()> {
    let p = &input["policy"];
    let mut state = input["tables"].clone();
    let mut seen = BTreeMap::new();
    let mut labels: BTreeMap<String, (String, String)> = BTreeMap::new();
    let graph = matches!(arm, "graph" | "graph_attempts");
    ensure!(graph || matches!(arm, "literal" | "alias" | "exact" | "none"));
    let mut digest = vec![];
    for (index, step) in scenario["steps"]
        .as_array()
        .context("steps")?
        .iter()
        .enumerate()
    {
        let q = &step["q"];
        let k = index as i32 + 1;
        ensure!(q["snapshot"] == k && q["parts"] == json!(["A"]) && q["budget"] == 10);
        let start = Instant::now();
        let exact = exact_key(q);
        let mut s = store::read(tx, q, p, graph)?;
        let sql_us = start.elapsed().as_micros();
        match arm {
            "none" => s.rows.clear(),
            "exact" => s.rows.retain(|v| labels[string(&v.obs["id"])].0 == exact),
            "literal" => s
                .rows
                .retain(|v| labels[string(&v.obs["id"])].1 == q["query"]),
            _ => {}
        }
        if arm == "exact" {
            s.attempts.retain(|a| labels[string(&a["id"])].0 == exact);
        } else if arm != "graph_attempts" {
            s.attempts.clear();
        }
        let answer = search::finish(assess::evaluate(q, p, &s, graph)?, q, p, &s.attempts)?;
        let id = string(&answer["id"]).to_owned();
        let read_us = start.elapsed().as_micros();
        ensure!(matches!(
            string(&answer["dispatch"]),
            "SEND_A" | "HOLD_A" | "NONE"
        ));
        let send = answer["dispatch"] == "SEND_A";
        let mut written = J::Null;
        if send {
            let data = &step["write"];
            ensure!(data["attempts"].as_array().context("attempt")?.len() == 1);
            apply(tx, data, &mut state, &mut seen, &mut labels, q, k + 1)?;
            written = data["attempts"][0]["id"].clone();
        }
        store::seal(tx, p, k + 1)?;
        let elapsed = start.elapsed().as_micros();
        digest.push(id);
        emit(
            json!({"event":"step","arm":arm,"unknown":scenario["unknown"],"trial":trial,
            "seq":index,"answer":answer,"written":written,"sql_us":sql_us,"read_us":read_us,"elapsed_us":elapsed}),
        )?;
    }
    let counts = store::roundtrip(tx, &state)?;
    emit(
        json!({"event":"trajectory","arm":arm,"unknown":scenario["unknown"],"trial":trial,
             "records":counts,"decisions":hash(&json!(digest)),"usage":resources()}),
    )
}

pub(super) fn run() -> Result<()> {
    ensure!(std::env::var("KG_EPHEMERAL").as_deref() == Ok("D0"));
    let input: J = serde_json::from_reader(stdin().lock())?;
    let p = &input["policy"];
    let mut db = store::connect()?;
    store::init(&mut db)?;
    store::stage(&mut db, &input["tables"], 1, Some(p))?;
    let scenarios = input["scenarios"].as_array().context("scenarios")?;
    for sc in scenarios {
        let mut queries = vec![];
        let mut tables = json!({"observations":[],"assertions":[]});
        for step in sc["steps"].as_array().context("steps")? {
            queries.push(step["q"].clone());
            for table in ["observations", "assertions"] {
                if let Some(rows) = step["write"][table].as_array() {
                    tables[table]
                        .as_array_mut()
                        .unwrap()
                        .extend(rows.iter().cloned());
                }
            }
        }
        validate(&Batch {
            policy: p.clone(),
            tables,
            queries,
        })?;
    }
    for trial in 1..=input["replays"].as_i64().context("replays")? as i32 {
        for sc in scenarios {
            for arm in input["arms"].as_array().context("arms")? {
                let mut tx = db.transaction()?;
                trajectory(&mut tx, &input, sc, string(arm), trial)?;
                tx.rollback()?;
            }
        }
    }
    ensure!(
        db.query_one("SELECT count(*) FROM journal", &[])?
            .get::<_, i64>(0)
            == 1
    );
    store::roundtrip(&mut db, &input["tables"])?;
    emit(json!({"event":"complete","usage":resources()}))
}

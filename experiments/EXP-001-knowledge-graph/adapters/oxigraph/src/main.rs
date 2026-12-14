mod integrity;
mod operations;
mod query;
mod rdf;
mod retention;

use anyhow::{Result, bail, ensure};
use kg_core::{Batch, J, json, string, validate};
use oxigraph::store::Store;
use std::{
    fs,
    io::{stdin, stdout},
    path::Path,
};

fn bytes(path: &Path) -> Result<u64> {
    let mut total = 0;
    for entry in fs::read_dir(path)? {
        let file = entry?;
        let meta = file.metadata()?;
        total += if meta.is_dir() {
            bytes(&file.path())?
        } else {
            meta.len()
        };
    }
    Ok(total)
}

fn ingest(store: &Store, batch: &Batch, suite: &str) -> Result<J> {
    validate(batch)?;
    let p = &batch.policy;
    let mut ops = if suite == "d0" {
        operations::ingest(store, batch)?
    } else {
        ensure!(store.is_empty()?);
        rdf::stage(store, &batch.tables, 1, p)?;
        json!({})
    };
    let k1 = batch
        .queries
        .iter()
        .filter(|q| q["snapshot"] == 1)
        .cloned()
        .collect::<Vec<_>>();
    let before = query::assess_batch(store, &k1, p)?;
    rdf::stage(store, &batch.tables, 2, p)?;
    let answers = query::assess_batch(store, &batch.queries, p)?;
    ensure!(
        before.iter().eq(batch
            .queries
            .iter()
            .zip(&answers)
            .filter(|(q, _)| q["snapshot"] == 1)
            .map(|(_, a)| a)),
        "K1 changed"
    );
    let tables = rdf::export(store)?;
    for name in kg_core::model::TABLES {
        let mut source = batch.tables[name].as_array().unwrap().clone();
        source.sort_by(|x, y| string(&x["id"]).cmp(string(&y["id"])));
        ensure!(tables[name] == json!(source), "round-trip failed in {name}");
    }
    store.flush()?;
    let stats = json!({"quads":store.len()?,"named_graphs":store.named_graphs().collect::<Result<Vec<_>,_>>()?.len(),
                     "directory_bytes_after_flush":bytes(Path::new("db"))?});
    let checked = retention::ox_review::roundtrip(store, &answers)?;
    let mut plans = J::Null;
    if suite == "d0" {
        plans = query::plans(store, &batch.queries[0])?;
        operations::archive(store, &batch.queries, p, &mut ops)?;
    }
    if suite == "extra" {
        retention::cache_pairs(store, &batch.queries, &answers)?;
    }
    Ok(
        json!({"answers":{"B4":answers},"operations":ops,"roundtrip":rdf::digests(&tables),"cache_roundtrips":checked,
        "replayed_per_arm":before.len(),"store":stats,"plans":plans}),
    )
}

fn main() -> Result<()> {
    ensure!(
        std::env::var("KG_EPHEMERAL").as_deref() == Ok("D0"),
        "requires isolated D0 runner"
    );
    if std::env::args().nth(1).as_deref() == Some("bench") {
        return benchmark();
    }
    let args = std::env::args().collect::<Vec<_>>();
    ensure!(args.len() == 3);
    let (phase, suite) = (args[1].as_str(), args[2].as_str());
    ensure!(matches!(
        (phase, suite),
        ("integrity", "integrity")
            | ("load" | "resume" | "audit", "d0" | "extra" | "history")
            | ("crash", "d0")
    ));
    let mut input: J = serde_json::from_reader(stdin().lock())?;
    let store = Store::open("db")?;
    if phase == "integrity" {
        serde_json::to_writer(stdout().lock(), &retention::ox_review::run(&store, &input)?)?;
        return Ok(());
    }
    if phase == "crash" {
        ensure!(suite == "d0");
        return operations::crash(&store, &input["tables"]);
    }
    let out = if phase == "load" {
        ingest(&store, &serde_json::from_value(input)?, suite)?
    } else {
        // Reopened containers receive only the requirements and policy.
        ensure!(input.get("tables").is_none());
        input["tables"] = rdf::export(&store)?;
        let batch: Batch = serde_json::from_value(input)?;
        validate(&batch)?;
        let (qs, p) = (&batch.queries, &batch.policy);
        let roundtrip = rdf::digests(&batch.tables);
        match phase {
            "resume" => {
                let answers = query::assess_batch(&store, qs, p)?;
                let mut operations = json!({});
                if suite == "d0" {
                    operations["REVOKED"] = retention::revoke(&store, qs, p)?;
                }
                let deleted = retention::delete(&store, qs, &answers, suite)?;
                json!({"answers":{"B4":answers},"roundtrip":roundtrip,"operations":operations,"deleted":deleted})
            }
            "audit" => {
                json!({"roundtrip":roundtrip,"erasure":retention::audit(&store,qs,p,suite)?})
            }
            _ => bail!("unknown phase"),
        }
    };
    store.flush()?;
    serde_json::to_writer(stdout().lock(), &out)?;
    Ok(())
}

fn benchmark() -> Result<()> {
    use kg_core::bench::{emit, load, measure, resources};
    let start = std::time::Instant::now();
    let store = Store::open("db")?;
    let init = start.elapsed().as_micros();
    match std::env::args().nth(2).as_deref() {
        Some("load") => {
            ensure!(store.is_empty()?);
            load(|batch, k| {
                let mut tx = store.start_transaction()?;
                rdf::write(&mut tx, &batch.tables, None)?;
                rdf::seal(&mut tx, k.into(), &batch.policy)?;
                tx.commit()?;
                store.flush()?;
                Ok(J::Null)
            })?;
            let usage = resources();
            let records = rdf::digests(&rdf::export(&store)?);
            emit(
                json!({"event":"loaded","init_us":init,"records":records,"quads":store.len()?,"usage":usage}),
            )
        }
        Some("read") => {
            let spec: J = serde_json::from_reader(stdin().lock())?;
            measure(&spec, |qs| query::assess_batch(&store, qs, &spec["policy"]))?;
            emit(json!({"event":"plans","plans":query::plans(&store,&spec["queries"][0])?}))
        }
        _ => bail!("KG05 phase"),
    }
}

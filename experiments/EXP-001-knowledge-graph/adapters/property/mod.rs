//! KG-03 property graph adapters. Single-writer, offline D0 correctness run.
mod age;
pub(crate) mod bench;
pub(crate) mod grouped;
mod native;
mod neo;
mod operations;
mod projection;
mod read;
mod review;
mod stream;

use crate::{Batch, J, hash, json, validate};
use anyhow::{Result, bail, ensure};
use projection::Projection;

macro_rules! chain {
    () => { "<-[:About]-(a:Assertion)<-[:Observed]-(o:Observation)-[:BasedOn]->(e:Evidence)-[:InVersion]->(v:Version)-[:FromSource]->(s:Source) WHERE a.acl='public_fixture' AND s.acl='public_fixture'" };
}
const ARCHIVE_PROOF: &str = chain!();
const PROOF: &str = concat!(
    "MATCH (t:Term)",
    chain!(),
    " RETURN [t.code,a.code,o.code,e.code,v.code,s.code]"
);
const ARCS: &str = "MATCH (a:Term)-[r:Arc]->(b:Term) RETURN [r.code,a.code,b.code]";
const SUPPLY:&str="MATCH (x:Term)<-[:About]-(a:Assertion)-[:RefersTo]->(y:Term)<-[:About]-(b:Assertion)-[:RefersTo]->(z:Term)
 WHERE x.code='company:C110' AND z.code='company:C112' AND a.verb='supplies@1' AND b.verb='supplies@1'
 AND a.acl='public_fixture' AND b.acl='public_fixture' RETURN [a.code,y.code,b.code]";
const DIRECT:&str="MATCH (x:Term)<-[:About]-(a:Assertion)-[:RefersTo]->(z:Term)
 WHERE x.code='company:C110' AND z.code='company:C112' AND a.verb='supplies@1' AND a.acl='public_fixture' RETURN [a.code]";
const CLASS:&str="MATCH (x:Term)-[a:Arc]->(y:Term)-[b:Arc]->(z:Term)
 WHERE x.code='software:1c-erp' AND z.code='class:enterprise_software' RETURN [a.code,y.code,b.code]";

#[derive(PartialEq, Eq, Copy, Clone)]
enum Delivery {
    Normal,
    Race,
    Interrupt,
}

trait Engine {
    fn targeted(
        &mut self,
        q: &J,
        p: &J,
        trace: &mut native::Trace,
        explain: bool,
    ) -> Result<kg_core::model::Slice>;
    fn deliver(&mut self, tables: &J, mode: Delivery) -> Result<bool>;
    fn write_receipts(&mut self, rows: &[(&str, &J)]) -> Result<Option<String>>;
    fn probe(&mut self, table: &str, row: &J) -> Result<Option<String>>;
    fn save(&mut self, manifest: &J, answer: &J) -> Result<()> {
        let rejection = self.write_receipts(&[("research", manifest), ("cached", answer)])?;
        ensure!(rejection.is_none(), "valid receipt rejected: {rejection:?}");
        Ok(())
    }
    fn saved(&mut self) -> Result<J>;
    fn revoke(&mut self) -> Result<()>;
    fn erase(&mut self, source: &str, keys: &J) -> Result<()>;
    fn info(&mut self) -> Result<J>;
    fn load(&mut self, tables: &J, p: &J, k: i32) -> Result<()>;
    fn documents(&mut self) -> Result<J>;
    fn cypher(&mut self, text: &str) -> Result<Vec<J>>;
    fn archive(&self, condition: &str) -> String;
    fn plan(&mut self, text: &str) -> Result<J>;
    fn cancel(&mut self, ms: u64) -> Result<()>;
    fn finish(&mut self) -> Result<()>;
}

fn inspect(db: &mut dyn Engine, k: i64, p: &J) -> Result<(J, J)> {
    let seals = db.cypher("MATCH (s:Snapshot) RETURN [s.code,s.policy] ORDER BY s.code")?;
    ensure!(
        seals
            == (1..=k)
                .map(|n| json!([format!("K{n}"), hash(p)]))
                .collect::<Vec<_>>(),
        "snapshot or policy mismatch"
    );
    let tables = db.documents()?;
    let projection = Projection::new(&tables, false);
    let nodes=db.cypher("MATCH (n) WHERE n.bucket IS NOT NULL RETURN [labels(n)[0],n.code,n.bucket,n.acl,n.verb,n.edition,n.growth,n.pos,n.kind,n.subject,n.effective]")?;
    let edges = db.cypher(
        "MATCH (a)-[r]->(b) RETURN [type(r),labels(a)[0],a.code,labels(b)[0],b.code,properties(r)]",
    )?;
    let stats = json!({"projection":projection.check(nodes,edges)?,"records":projection::rows(&tables)?,"snapshots":seals});
    Ok((tables, stats))
}

fn probes(
    db: &mut dyn Engine,
    queries: &[J],
    answers: &[J],
    p: &J,
    plans: &mut J,
    initial: bool,
) -> Result<J> {
    let supply = db.cypher(SUPPLY)?;
    let direct = db.cypher(DIRECT)?;
    let class = db.cypher(CLASS)?;
    ensure!(supply.len() == 1 && supply[0][1] == "company:C111" && direct.is_empty());
    ensure!(class.len() == 1 && class[0][1] == "class:ERP");
    for (name, text) in [
        ("proof", PROOF),
        ("class", CLASS),
        ("supply", SUPPLY),
        ("direct", DIRECT),
    ] {
        plans[name] = json!({"query":text,"explain":db.plan(text)?});
    }
    let pos = queries
        .iter()
        .position(|q| q["subject_id"] == "company:C1" && q["snapshot"] == 1)
        .unwrap();
    let q = &queries[pos];
    let answer = &answers[pos];
    let link = &answer["proof"][0];
    ensure!(answer["status"] == "SATISFIED" && answer["proof"].as_array().unwrap().len() == 1);
    let mut manifests = vec![];
    for condition in ["> 10", ">= 11"] {
        let text = db.archive(condition);
        let result = db.cypher(&text)?;
        ensure!(
            result
                == [json!([
                    q["subject_id"],
                    link["assertion"],
                    link["observation"],
                    link["evidence"],
                    link["source_version"],
                    link["source"]
                ])],
            "archive proof mismatch"
        );
        let mut manifest = json!({"program":hash(&json!(format!("growth {condition}"))),"input":q["id"],"candidates":[q["subject_id"]],
            "archive":"archive@1","snapshot":"K1","policy":hash(p),"result":answer["id"],"proof":result,
            "access":q["access"],"facts":answer["proof"]});
        manifest["id"] = json!(hash(&manifest));
        if initial {
            db.save(&manifest, answer)?;
        }
        manifests.push(manifest);
        if initial {
            operations::verify_saved(db, &manifests, answer)?;
        }
        plans[format!("archive {condition}")] = json!({"query":text,"explain":db.plan(&text)?});
    }
    ensure!(manifests[0]["id"] != manifests[1]["id"]);
    operations::verify_saved(db, &manifests, answer)?;
    Ok(json!({"supply":supply,"direct":direct,"class":class,"archive":manifests}))
}

pub fn run(mut input: J) -> Result<J> {
    ensure!(std::env::var("KG_EPHEMERAL").as_deref() == Ok("D0"));
    let args = std::env::args().collect::<Vec<_>>();
    if args.len() == 4 && args[2] == "B2" && matches!(args[3].as_str(), "lag" | "recover") {
        return age::lag(input, args[3] == "lag");
    }
    if args.len() == 4 && args[3] == "integrity" {
        let mut db: Box<dyn Engine> = match args[2].as_str() {
            "B2" => Box::new(age::Age::connect(true)?),
            "B3" => Box::new(neo::Neo::connect(true)?),
            _ => bail!("unknown graph"),
        };
        let doc = review::integrity(db.as_mut(), &input)?;
        db.finish()?;
        return Ok(doc);
    }
    ensure!(
        args.len() == 4
            && matches!(
                args[3].as_str(),
                "load" | "resume" | "erased" | "targeted" | "batch"
            )
    );
    let initial = args[3] == "load";
    let suite = input.as_object_mut().unwrap().remove("suite").unwrap();
    if !initial {
        ensure!(input.get("tables").is_none(), "data sent on restart");
        input["tables"] = json!(null);
    }
    let batch: Batch = serde_json::from_value(input)?;
    let p = &batch.policy;
    let queries = &batch.queries;
    if initial {
        validate(&batch)?;
    }
    let mut db: Box<dyn Engine> = match args[2].as_str() {
        "B2" => Box::new(age::Age::connect(initial)?),
        "B3" => Box::new(neo::Neo::connect(initial)?),
        _ => bail!("unknown graph"),
    };
    let db = db.as_mut();
    let info = db.info()?;
    if matches!(args[3].as_str(), "targeted" | "batch") {
        let data = if args[3] == "targeted" {
            native::run(db, p, queries, 2, false)?
        } else {
            let start = std::time::Instant::now();
            let tables = db.documents()?;
            let (answers, chains) = read::answers(db, &tables, p, queries, 2)?;
            json!({"answers":answers,"elapsed_us":start.elapsed().as_micros(),"proof_rows":chains})
        };
        db.finish()?;
        return Ok(data);
    }
    if args[3] == "erased" {
        if suite == "extra" {
            let result = review::audit(db, p, queries)?;
            db.finish()?;
            return Ok(result);
        }
        ensure!(suite == "d0");
        let result = operations::after_erasure(db, p, queries)?;
        db.finish()?;
        return Ok(result);
    }
    let mut before = None;
    let mut native_k1 = J::Null;
    let mut operations = json!({});
    if initial {
        let k1 = projection::stage(&batch.tables, 1);
        if suite == "d0" {
            operations = operations::ingest(db, &k1, p, queries)?;
        } else {
            db.load(&k1, p, 1)?;
        }
        let (tables, mut stats) = inspect(db, 1, p)?;
        ensure!(projection::rows(&k1)? == stats["records"], "K1 changed");
        let (early, chains) = read::answers(db, &tables, p, queries, 1)?;
        stats["chains"] = json!(chains);
        let targeted = native::run(db, p, queries, 1, false)?;
        ensure!(targeted["answers"] == json!(early), "targeted K1 mismatch");
        native_k1 = json!({"count":early.len(),"sha256":hash(&targeted["answers"]),"trace":targeted["trace"]});
        before = Some((early, stats));
        db.load(&projection::stage(&batch.tables, 2), p, 2)?;
    }
    let (tables, mut stats) = inspect(db, 2, p)?;
    if initial {
        ensure!(
            projection::rows(&batch.tables)? == stats["records"],
            "K2 changed"
        );
    }
    validate(&Batch {
        tables: tables.clone(),
        queries: queries.clone(),
        policy: p.clone(),
    })?;
    let targeted = native::run(db, p, queries, 2, initial && suite == "d0")?;
    let start = std::time::Instant::now();
    let export = db.documents()?;
    let (answers, chains) = read::answers(db, &export, p, queries, 2)?;
    let elapsed = start.elapsed().as_micros();
    for (idx, answer) in answers.iter().enumerate() {
        ensure!(
            targeted["answers"][idx] == *answer,
            "targeted mismatch at {idx} {} expected {} got {}",
            queries[idx]["subject_id"],
            answer["status"],
            targeted["answers"][idx]["status"]
        );
    }
    stats["chains"] = json!(chains);
    let mut plans = json!({});
    let mut doc = json!({"info":info,"answers":answers,"final":stats});
    doc["targeted"] = targeted;
    doc["targeted_k1"] = native_k1;
    doc["batch_us"] = json!(elapsed);
    if let Some((early, mut k1)) = before {
        let repeated: Vec<_> = queries
            .iter()
            .zip(&answers)
            .filter(|(q, _)| q["snapshot"] == 1)
            .map(|(_, a)| a)
            .collect();
        ensure!(json!(early) == json!(repeated), "K1 replay");
        k1["answers"] = json!({"count":early.len(),"sha256":hash(&json!(early))});
        doc["k1"] = k1;
    }
    if suite == "d0" {
        doc["probes"] = probes(db, queries, &answers, p, &mut plans, initial)?;
        if initial {
            operations::archive(&mut operations, &doc["probes"], &answers[0]);
        } else {
            let (revoked, erased) = operations::retention(db, &tables, p, queries, &answers[0])?;
            operations["REVOKED"] = revoked;
            doc["post_erase"] = erased;
        }
        doc["operations"] = operations;
        doc["plans"] = plans;
    }
    if suite == "extra" && !initial {
        doc["erasure"] = review::pairs(db, p, queries, &answers)?;
    }
    db.finish()?;
    Ok(doc)
}

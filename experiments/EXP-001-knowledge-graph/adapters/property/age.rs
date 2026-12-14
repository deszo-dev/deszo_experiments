use super::{
    ARCHIVE_PROOF, Engine, Projection,
    projection::{LINKS, labels},
};
use crate::{
    J, hash, json,
    store::{self, TABLES},
    string,
};
use anyhow::{Context, Result, ensure};
use postgres::{Client, error::SqlState};
use std::collections::HashMap;

pub struct Age(pub(super) Client);

// The query text consists only of static adapter templates. Fixture values
// go through typed SQL parameters. The K1/K2 marker uses internal constants.
fn sql(text: &str) -> String {
    if text.starts_with("SELECT ") {
        return text.to_owned();
    }
    format!("SELECT c.x::text::jsonb FROM cypher('deszo',$cy${text}$cy$) AS c(x agtype)")
}

impl Age {
    pub fn connect(initial: bool) -> Result<Self> {
        let mut db = store::connect()?;
        if initial {
            store::init(&mut db)?;
            db.batch_execute("CREATE EXTENSION age")?;
        }
        db.batch_execute("LOAD 'age'; SET search_path TO ag_catalog,kg01,public")?;
        if initial {
            db.batch_execute("SELECT create_graph('deszo')")?;
            for label in labels() {
                db.batch_execute(&format!("SELECT create_vlabel('deszo','{label}')"))?;
            }
            for (label, _, _) in LINKS {
                db.batch_execute(&format!("SELECT create_elabel('deszo','{label}')"))?;
            }
        }
        Ok(Self(db))
    }
}

impl Engine for Age {
    fn targeted(
        &mut self,
        q: &J,
        p: &J,
        trace: &mut super::native::Trace,
        explain: bool,
    ) -> Result<kg_core::model::Slice> {
        super::native::pg(self, q, p, trace, explain)
    }
    fn deliver(&mut self, tables: &J, mode: super::Delivery) -> Result<bool> {
        use super::Delivery;
        use std::{
            sync::{Arc, Barrier},
            thread,
        };
        if mode == Delivery::Race {
            let barrier = Arc::new(Barrier::new(2));
            let peers = (0..2)
                .map(|_| {
                    let ready = barrier.clone();
                    let pack = tables.clone();
                    let mut connection = Self::connect(false)?;
                    Ok(thread::spawn(move || {
                        ready.wait();
                        connection.deliver(&pack, Delivery::Normal)
                    }))
                })
                .collect::<Result<Vec<_>>>()?;
            for peer in peers {
                ensure!(peer.join().unwrap()?);
            }
            return Ok(true);
        }
        let mut writer = if mode == Delivery::Interrupt {
            Some(store::connect()?)
        } else {
            None
        };
        let connection = writer.as_mut().unwrap_or(&mut self.0);
        let mut tx = connection.transaction()?;
        for name in TABLES {
            if tables[name].is_array()
                && let Err(e) = store::insert(&mut tx, name, &tables[name])
            {
                if e.to_string() == format!("immutable key collision in {name}") {
                    tx.rollback()?;
                    return Ok(false);
                }
                return Err(e);
            }
        }
        if mode == Delivery::Interrupt {
            let pid: i32 = tx.query_one("SELECT pg_backend_pid()", &[])?.get(0);
            let mut control = store::connect()?;
            ensure!(
                control
                    .query_one("SELECT pg_terminate_backend($1,3000)", &[&pid])?
                    .get::<_, bool>(0)
            );
            ensure!(tx.commit().is_err());
            return Ok(false);
        }
        tx.commit()?;
        Ok(true)
    }

    fn write_receipts(&mut self, rows: &[(&str, &J)]) -> Result<Option<String>> {
        let mut tx = self.0.transaction()?;
        for &(name, doc) in rows {
            match name {
                "research" => store::insert(&mut tx, name, &json!([doc]))?,
                "cached" => {
                    tx.execute(
                        "INSERT INTO cached(answer) VALUES ($1) ON CONFLICT (id) DO NOTHING",
                        &[doc],
                    )?;
                    let stored: J = tx
                        .query_one(
                            "SELECT answer FROM cached WHERE id=$1",
                            &[&string(&doc["id"])],
                        )?
                        .get(0);
                    ensure!(stored == *doc, "changed cache key");
                }
                _ => anyhow::bail!("unexpected receipt"),
            }
        }
        tx.commit()?;
        Ok(None)
    }

    fn probe(&mut self, table: &str, row: &J) -> Result<Option<String>> {
        let result = if matches!(table, "research" | "cached") {
            self.write_receipts(&[(table, row)])
        } else {
            self.deliver(&json!({table:[row]}), super::Delivery::Normal)
                .map(|_| None)
        };
        match result {
            Ok(value) => Ok(value),
            Err(err) => {
                let state = err.downcast_ref::<postgres::Error>().and_then(|e| e.code());
                match state {
                    Some(&SqlState::FOREIGN_KEY_VIOLATION | &SqlState::CHECK_VIOLATION) => {
                        Ok(Some(state.unwrap().code().into()))
                    }
                    _ => Err(err),
                }
            }
        }
    }

    fn saved(&mut self) -> Result<J> {
        Ok(self
            .0
            .query_one(
                "SELECT jsonb_build_object(
            'cache',ARRAY(SELECT answer FROM cached ORDER BY id),
            'research',ARRAY(SELECT doc FROM research ORDER BY id),
            'audit',ARRAY(SELECT restriction FROM audit ORDER BY restriction))",
                &[],
            )?
            .get(0))
    }

    fn revoke(&mut self) -> Result<()> {
        self.0
            .batch_execute("INSERT INTO audit VALUES ('revoked')")?;
        Ok(())
    }

    fn erase(&mut self, source: &str, keys: &J) -> Result<()> {
        let mut tx = self.0.transaction()?;
        ensure!(tx.execute("DELETE FROM sources WHERE id=$1", &[&source])? == 1);
        let removed=tx.execute("DELETE FROM assertions a WHERE id IN (SELECT jsonb_array_elements_text($1::jsonb->'assertions'))
                AND NOT EXISTS (SELECT FROM observations WHERE assertion=a.id)",&[keys])?;
        ensure!(removed == keys["assertions"].as_array().unwrap().len() as u64);
        tx.execute(
            "DELETE FROM deszo._ag_label_edge e USING deszo._ag_label_vertex v
            WHERE (e.start_id=v.id OR e.end_id=v.id)
              AND ($1::jsonb->(v.properties::text::jsonb->>'bucket')) ? (v.properties::text::jsonb->>'code')",
            &[keys],
        )?;
        tx.execute(
            "DELETE FROM deszo._ag_label_vertex WHERE ($1::jsonb->(properties::text::jsonb->>'bucket')) ? (properties::text::jsonb->>'code')",
            &[keys],
        )?;
        tx.batch_execute("INSERT INTO audit VALUES ('erased')")?;
        tx.commit()?;
        Ok(())
    }
    fn info(&mut self) -> Result<J> {
        Ok(self.0.query_one("SELECT jsonb_build_object('postgres',current_setting('server_version'),'age',extversion) FROM pg_extension WHERE extname='age'",&[])?.get(0))
    }

    fn load(&mut self, tables: &J, p: &J, k: i32) -> Result<()> {
        let graph = Projection::new(tables, false);
        let mut tx = self.0.transaction()?;
        for bucket in TABLES {
            store::insert(&mut tx, bucket, &tables[bucket])?;
        }
        store::seal(&mut tx, p, k)?;
        publish(&mut tx, graph, p, k)?;
        tx.commit()?;
        self.0.batch_execute("ANALYZE")?;
        Ok(())
    }

    fn documents(&mut self) -> Result<J> {
        let mut tables = json!({});
        for name in TABLES {
            let docs: Vec<J> = self
                .0
                .query(&format!("SELECT doc FROM kg01.{name}"), &[])?
                .iter()
                .map(|r| r.get(0))
                .collect();
            tables[name] = J::Array(docs);
        }
        Ok(tables)
    }

    fn cypher(&mut self, text: &str) -> Result<Vec<J>> {
        Ok(self
            .0
            .query(&sql(text), &[])
            .with_context(|| text.to_owned())?
            .iter()
            .map(|r| r.get(0))
            .collect())
    }

    fn archive(&self, condition: &str) -> String {
        format!("SELECT c.x::text::jsonb FROM kg01.archive z JOIN cypher('deszo',$cy$MATCH (t:Term){ARCHIVE_PROOF} RETURN [t.code,a.code,o.code,e.code,v.code,s.code]$cy$) AS c(x agtype)
                 ON z.id=(c.x::text::jsonb->>0)
                 WHERE z.doc->>'snapshot'='archive@1' AND (z.doc->>'growth')::integer {condition}")
    }

    fn plan(&mut self, text: &str) -> Result<J> {
        let stmt = sql(text);
        let plan: J = self
            .0
            .query_one(&format!("EXPLAIN (FORMAT JSON) {stmt}"), &[])?
            .get(0);
        Ok(json!({"sql":stmt,"plan":plan}))
    }

    fn cancel(&mut self, ms: u64) -> Result<()> {
        let mut tx = self.0.transaction()?;
        tx.batch_execute(&format!("SET LOCAL statement_timeout='{ms}ms'"))?;
        let error = tx
            .query_one("SELECT pg_sleep(0.05),count(*) FROM journal", &[])
            .unwrap_err();
        ensure!(
            error.code() == Some(&SqlState::QUERY_CANCELED),
            "unexpected SQL error {error}"
        );
        tx.rollback()?;
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        Ok(())
    }
}

fn publish(tx: &mut postgres::Transaction, graph: Projection, p: &J, k: i32) -> Result<()> {
    publish_chunk(tx, graph, p, k, true, false)
}
pub(super) fn publish_chunk(
    tx: &mut postgres::Transaction,
    graph: Projection,
    p: &J,
    k: i32,
    last: bool,
    bounded: bool,
) -> Result<()> {
    // Bulk-load the AGE labels inside the same transaction as the SQL journal.
    // Let AGE generate graphids, resolve endpoints against both snapshots.
    let mut ids = HashMap::new();
    for label in labels() {
        if let Some(rows) = graph.nodes.get(label) {
            let insert = format!(
                r#"INSERT INTO deszo."{label}"(properties)
                    SELECT value::text::agtype FROM jsonb_array_elements($1)"#
            );
            if bounded {
                // KG-05 groups keep each proof chain together. Only Term endpoints
                // (the registry) can cross a chunk boundary.
                for r in tx.query(
                    &format!(r#"{insert} RETURNING properties::text::jsonb->>'code',id::text"#),
                    &[&J::Array(rows.clone())],
                )? {
                    if label != "Term" {
                        ensure!(
                            ids.insert((label, r.get::<_, String>(0)), r.get::<_, String>(1))
                                .is_none()
                        );
                    }
                }
            } else {
                tx.execute(&insert, &[&json!(rows)])?;
            }
        }
        if bounded && label != "Term" {
            continue;
        }
        let select =
            format!(r#"SELECT properties::text::jsonb->>'code',id::text FROM deszo."{label}""#);
        for row in tx.query(&select, &[])? {
            let code: String = row.get(0);
            let id: String = row.get(1);
            ensure!(ids.insert((label, code), id).is_none(), "duplicate vertex");
        }
    }
    for (kind, src, dst) in LINKS {
        if let Some(edges) = graph.edges.get(kind) {
            let mut values = vec![];
            for e in edges {
                let a = ids
                    .get(&(src, string(&e["src"]).to_owned()))
                    .context("missing source")?;
                let b = ids
                    .get(&(dst, string(&e["dst"]).to_owned()))
                    .context("missing destination")?;
                values.push(json!({"src":a,"dst":b,"props":e["props"]}));
            }
            let insert = format!(
                r#"INSERT INTO deszo."{kind}"(start_id,end_id,properties)
                    SELECT (value->>'src')::graphid,(value->>'dst')::graphid,(value->>'props')::agtype
                    FROM jsonb_array_elements($1)"#
            );
            ensure!(tx.execute(&insert, &[&J::Array(values)])? == edges.len() as u64);
        }
    }
    if !last {
        return Ok(());
    }
    let marker = sql(&format!(
        "CREATE (s:Snapshot {{code:'K{k}', policy:'{}'}}) RETURN [s.code]",
        hash(p)
    ));
    let code: J = tx.query_one(&marker, &[])?.get(0);
    ensure!(code == json!([format!("K{k}")]));
    Ok(())
}

// A separate, intentionally asynchronous stack. No inspect() until the
// marker catches up. Rebuild only from the committed canonical journal.
pub(super) fn lag(input: J, initial: bool) -> Result<J> {
    let mut db = Age::connect(initial)?;
    let p = &input["policy"];
    let queries: Vec<_> = input["queries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|q| q["snapshot"] == 2 && q["projection"].is_null())
        .cloned()
        .collect();
    ensure!(!queries.is_empty());
    if initial {
        let batch: crate::Batch = serde_json::from_value(input.clone())?;
        crate::validate(&batch)?;
        db.load(&super::projection::stage(&batch.tables, 1), p, 1)?;
        store::stage(&mut db.0, &batch.tables, 2, Some(p))?;
    } else {
        ensure!(input.get("tables").is_none());
    }
    let read = |db: &mut Age| -> Result<J> {
        let state: J =
            db.0.query_one(
                r#"SELECT jsonb_build_object(
          'journal',(SELECT max(position) FROM journal),
          'projection',(SELECT max(properties::text::jsonb->>'code') FROM deszo."Snapshot"),
          'events_sql',(SELECT count(*) FROM events),
          'events_graph',(SELECT count(*) FROM deszo."Event"),
          'arcs_graph',(SELECT count(*) FROM deszo."Arc"))"#,
                &[],
            )?
            .get(0);
        let result = super::native::run(db, p, &queries, 2, false)?;
        Ok(json!({"state":state,"answers":result["answers"],"trace":result["trace"]}))
    };
    let lagged = read(&mut db)?;
    ensure!(lagged["state"]["journal"] == 2 && lagged["state"]["projection"] == "K1");
    ensure!(lagged["trace"]["fallback"] == queries.len());
    let canonical = db.documents()?;
    let delta = super::projection::stage(&canonical, 2);
    let mut tx = db.0.transaction()?;
    publish(&mut tx, Projection::new(&delta, false), p, 2)?;
    if initial {
        tx.rollback()?;
        let failed = read(&mut db)?;
        ensure!(lagged == failed, "rolled back projection visible");
        Ok(json!({"lagged":lagged,"after_rollback":failed}))
    } else {
        tx.commit()?;
        let recovered = read(&mut db)?;
        ensure!(recovered["trace"]["fallback"] == 0 && recovered["state"]["projection"] == "K2");
        let (_, stats) = super::inspect(&mut db, 2, p)?;
        Ok(json!({"reopened":lagged,"recovered":recovered,"final":stats}))
    }
}

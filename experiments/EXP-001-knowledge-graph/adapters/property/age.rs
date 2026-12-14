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

pub struct Age(Client);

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

    fn save(&mut self, manifest: &J, answer: &J) -> Result<()> {
        let mut tx = self.0.transaction()?;
        store::insert(&mut tx, "research", &json!([manifest]))?;
        tx.execute(
            "INSERT INTO cached(answer) VALUES ($1) ON CONFLICT (id) DO NOTHING",
            &[answer],
        )?;
        tx.commit()?;
        Ok(())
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

    fn erase(&mut self, link: &J, keys: &J) -> Result<()> {
        let mut tx = self.0.transaction()?;
        ensure!(
            tx.execute(
                "DELETE FROM sources WHERE id=$1",
                &[&string(&link["source"])]
            )? == 1
        );
        ensure!(
            tx.execute(
                "DELETE FROM assertions WHERE id=$1 AND NOT EXISTS
            (SELECT FROM observations WHERE assertion=$1)",
                &[&string(&link["assertion"])]
            )? == 1
        );
        tx.execute(
            "DELETE FROM deszo._ag_label_edge e USING deszo._ag_label_vertex v
            WHERE (e.start_id=v.id OR e.end_id=v.id)
              AND v.properties::text::jsonb->>'code' IN (SELECT jsonb_array_elements_text($1))",
            &[keys],
        )?;
        tx.execute(
            "DELETE FROM deszo._ag_label_vertex WHERE properties::text::jsonb->>'code'
            IN (SELECT jsonb_array_elements_text($1))",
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
        // Bulk-load the AGE labels inside the same transaction as the SQL journal.
        // Let AGE generate graphids, resolve endpoints against both snapshots.
        let mut ids = HashMap::new();
        for label in labels() {
            if let Some(rows) = graph.nodes.get(label) {
                let insert = format!(
                    r#"INSERT INTO deszo."{label}"(properties)
                    SELECT value::text::agtype FROM jsonb_array_elements($1)"#
                );
                tx.execute(&insert, &[&json!(rows)])?;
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
                    values.push(json!({"src":a,"dst":b,"props":{"code":e["code"]}}));
                }
                let insert = format!(
                    r#"INSERT INTO deszo."{kind}"(start_id,end_id,properties)
                    SELECT (value->>'src')::graphid,(value->>'dst')::graphid,(value->>'props')::agtype
                    FROM jsonb_array_elements($1)"#
                );
                ensure!(tx.execute(&insert, &[&J::Array(values)])? == edges.len() as u64);
            }
        }
        store::seal(&mut tx, p, k)?;
        let marker = sql(&format!(
            "CREATE (s:Snapshot {{code:'K{k}', policy:'{}'}}) RETURN [s.code]",
            hash(p)
        ));
        let code: J = tx.query_one(&marker, &[])?.get(0);
        ensure!(code == json!([format!("K{k}")]));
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

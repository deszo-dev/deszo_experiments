use super::{
    ARCHIVE_PROOF, Engine, Projection,
    projection::{LINKS, labels},
};
use crate::{J, hash, json, store::TABLES, string};
use anyhow::{Result, ensure};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdout, Command, Stdio},
};

pub struct Neo {
    child: Child,
    output: BufReader<ChildStdout>,
}

fn statement(text: &str, params: J) -> J {
    json!({"text":text,"params":params})
}

impl Neo {
    pub(super) fn publish_chunk(&mut self, tables: &J, p: &J, k: i32, last: bool) -> Result<()> {
        let graph = Projection::new(tables, true);
        let (mut statements, mut counts) = nodes(graph.nodes);
        for (kind, src, dst) in LINKS {
            if let Some(edges) = graph.edges.get(kind) {
                statements.push(statement(&format!("UNWIND $rows AS r MATCH (a:{src} {{code:r.src}}),(b:{dst} {{code:r.dst}}) CREATE (a)-[e:{kind}]->(b) SET e=r.props RETURN count(e)"),json!({"rows":edges})));
                counts.push(edges.len());
            }
        }
        if last {
            statements.push(statement(
                "CREATE (:Snapshot {code:$code,policy:$policy})",
                json!({"code":format!("K{k}"),"policy":hash(p)}),
            ));
        }
        ensure!(
            self.send(json!({"statements":statements,"counts":counts}))? == true,
            "missing edge endpoint"
        );
        Ok(())
    }

    pub fn connect(initial: bool) -> Result<Self> {
        let mut child = Command::new("java")
            .args(std::env::var("KG_JVM")?.split_ascii_whitespace())
            .args(["-cp", "/var/lib/neo4j/lib/*", "Embedded.java"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let output = BufReader::new(child.stdout.take().unwrap());
        let mut db = Self { child, output };
        if initial {
            let ddl = labels()
                .into_iter()
                .chain(["Snapshot", "Research", "Assessment"])
                .map(|label| {
                    statement(
                        &format!("CREATE CONSTRAINT FOR (n:{label}) REQUIRE n.code IS UNIQUE"),
                        json!({}),
                    )
                })
                .collect::<Vec<_>>();
            db.send(json!({"statements":ddl}))?;
            db.cypher("CALL db.awaitIndexes(30)")?;
        }
        Ok(db)
    }

    pub(super) fn send(&mut self, request: J) -> Result<J> {
        let tx = self.child.stdin.as_mut().unwrap();
        serde_json::to_writer(&mut *tx, &request)?;
        tx.write_all(b"\n")?;
        tx.flush()?;
        let mut line = String::new();
        ensure!(
            self.output.read_line(&mut line)? > 0,
            "Neo4j stopped before reply"
        );
        Ok(serde_json::from_str(&line)?)
    }
}

fn nodes(data: std::collections::BTreeMap<&'static str, Vec<J>>) -> (Vec<J>, Vec<usize>) {
    let mut statements = vec![];
    let mut counts = vec![];
    for (label, rows) in data {
        statements.push(statement(
            &format!(
                "UNWIND $rows AS r MERGE (n:{label} {{code:r.code}})
            ON CREATE SET n=r WITH n,r WHERE n.doc=r.doc AND n.bucket=r.bucket RETURN count(n)"
            ),
            json!({"rows":rows}),
        ));
        counts.push(rows.len());
    }
    (statements, counts)
}

fn outcome(result: J) -> Result<Option<String>> {
    if result == true {
        return Ok(None);
    }
    let reason = result["rejected"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("unexpected transaction response: {result}"))?;
    Ok(Some(reason.into()))
}

impl Engine for Neo {
    fn targeted(
        &mut self,
        q: &J,
        p: &J,
        trace: &mut super::native::Trace,
        explain: bool,
    ) -> Result<kg_core::model::Slice> {
        super::native::neo(self, q, p, trace, explain)
    }
    fn deliver(&mut self, tables: &J, mode: super::Delivery) -> Result<bool> {
        use super::Delivery;
        let graph = Projection::new(tables, true);
        let (statements, counts) = nodes(graph.nodes);
        let result = self.send(json!({"statements":statements,"counts":counts,
            "interrupt":mode==Delivery::Interrupt,"race":mode==Delivery::Race}))?;
        if mode == Delivery::Race {
            ensure!(result == json!([true, true]));
            return Ok(true);
        }
        if mode == Delivery::Interrupt || result == false {
            return Ok(false);
        }
        Ok(outcome(result)?.is_none())
    }

    fn write_receipts(&mut self, rows: &[(&str, &J)]) -> Result<Option<String>> {
        let mut statements = vec![];
        for &(bucket, doc) in rows {
            let (label, field) = match bucket {
                "cached" => ("Assessment", "proof"),
                "research" => ("Research", "facts"),
                _ => anyhow::bail!("unknown materialization"),
            };
            let dependencies = doc[field]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|link| link["source"].as_str())
                .collect::<std::collections::BTreeSet<_>>();
            let item = json!({"bucket":bucket,"code":doc["id"],"doc":doc.to_string(),"sources":dependencies});
            statements.push(statement(
                &format!(
                    "UNWIND $rows AS r MERGE (n:{label} {{code:r.code}})
                 ON CREATE SET n.doc=r.doc,n.sources=r.sources
                 WITH n,r WHERE n.doc=r.doc AND n.sources=r.sources RETURN count(n)"
                ),
                json!({"rows":[item]}),
            ));
        }
        let result = self.send(json!({"statements":statements,"counts":vec![1;rows.len()]}))?;
        outcome(result)
    }

    fn probe(&mut self, table: &str, row: &J) -> Result<Option<String>> {
        if matches!(table, "research" | "cached") {
            self.write_receipts(&[(table, row)])
        } else {
            let pack = json!({table:[row]});
            let (statements, counts) = nodes(Projection::new(&pack, true).nodes);
            ensure!(!counts.is_empty(), "unrecognized table");
            outcome(self.send(json!({"statements":statements,"counts":counts}))?)
        }
    }

    fn saved(&mut self) -> Result<J> {
        let mut saved = json!({});
        for (name, label) in [("research", "Research"), ("cache", "Assessment")] {
            let rows = self.cypher(&format!("MATCH (n:{label}) RETURN n.doc ORDER BY n.code"))?;
            saved[name] = J::Array(
                rows.iter()
                    .map(|r| serde_json::from_str(string(r)))
                    .collect::<Result<_, _>>()?,
            );
        }
        saved["audit"] =
            J::Array(self.cypher("MATCH (a:Audit) RETURN a.action ORDER BY a.action")?);
        Ok(saved)
    }

    fn revoke(&mut self) -> Result<()> {
        self.cypher("CREATE (:Audit {action:'revoked'})")?;
        Ok(())
    }

    fn erase(&mut self, source: &str, keys: &J) -> Result<()> {
        self.send(json!({"statements":[
            statement("MATCH (n) WHERE n.bucket IS NOT NULL AND n.code IN $keys[n.bucket] DETACH DELETE n",json!({"keys":keys})),
            statement("MATCH (n) WHERE (n:Research OR n:Assessment) AND  $source IN n.sources DELETE n",json!({"source":source})),
            statement("CREATE (:Audit {action:'erased'})",json!({}))
        ]}))?;
        Ok(())
    }
    fn info(&mut self) -> Result<J> {
        Ok(json!(self.cypher(
            "CALL dbms.components() YIELD name, versions, edition RETURN [name,versions[0],edition]"
        )?))
    }

    fn load(&mut self, tables: &J, p: &J, k: i32) -> Result<()> {
        self.publish_chunk(tables, p, k, true)
    }

    fn documents(&mut self) -> Result<J> {
        let mut tables = json!({});
        for name in TABLES {
            tables[name] = json!([]);
        }
        for row in self.cypher("MATCH (n) WHERE n.bucket IS NOT NULL RETURN [n.bucket,n.doc]")? {
            let name = string(&row[0]);
            ensure!(TABLES.contains(&name));
            tables[name]
                .as_array_mut()
                .unwrap()
                .push(serde_json::from_str(string(&row[1]))?);
        }
        Ok(tables)
    }

    fn cypher(&mut self, text: &str) -> Result<Vec<J>> {
        let data = self.send(json!({"statements":[statement(text,json!({}))]}))?;
        Ok(serde_json::from_value(data)?)
    }

    fn archive(&self, condition: &str) -> String {
        format!(
            "MATCH (z:Archive)-[:Archived]->(t:Term){ARCHIVE_PROOF} AND z.edition='archive@1' AND z.growth {condition} RETURN [t.code,a.code,o.code,e.code,v.code,s.code]"
        )
    }

    fn plan(&mut self, text: &str) -> Result<J> {
        self.send(
            json!({"plan":true,"statements":[statement(&format!("EXPLAIN {text}"),json!({}))]}),
        )
    }

    fn cancel(&mut self, ms: u64) -> Result<()> {
        ensure!(self.send(json!({"cancel":ms}))? == true);
        Ok(())
    }

    fn finish(&mut self) -> Result<()> {
        self.child.stdin.take();
        ensure!(self.child.wait()?.success(), "Neo4j shutdown");
        Ok(())
    }
}

impl Drop for Neo {
    fn drop(&mut self) {
        self.child.stdin.take();
        let _ = self.child.wait();
    }
}

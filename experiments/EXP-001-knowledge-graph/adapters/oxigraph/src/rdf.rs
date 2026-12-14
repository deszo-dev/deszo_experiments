//! Reversible D0 mapping. IDs are data, never interpolated as SPARQL syntax.
use anyhow::{Context, Result, bail, ensure};
use kg_core::{J, canonical, hash, json, model::TABLES, proof, sha, string, timestamp};
use oxigraph::{
    model::{Literal, NamedNode, Quad, Term, vocab::xsd},
    store::{Store, Transaction},
};
use std::collections::{HashMap, HashSet};

pub const PREFIX: &str = "PREFIX g: <urn:exp001:graph:>
PREFIX f: <urn:exp001:field:>
PREFIX b: <urn:exp001:body:>
PREFIX l: <urn:exp001:link:>
";
fn iri(part: &str) -> NamedNode {
    NamedNode::new(format!("urn:exp001:{part}")).expect("static vocabulary or SHA-256")
}

pub fn node(table: &str, id: &str) -> NamedNode {
    iri(&format!("id:{table}:{}", sha(id.as_bytes())))
}

fn graph(table: &str) -> NamedNode {
    iri(&format!("graph:{table}"))
}

fn value(v: &J) -> Literal {
    match v {
        J::String(x) => Literal::from(x.as_str()),
        J::Bool(b) => Literal::from(*b),
        J::Number(n) if n.is_i64() => Literal::from(n.as_i64().unwrap()),
        _ => Literal::new_typed_literal(canonical(v), iri("json")),
    }
}

fn decode_value(t: &Term) -> Result<J> {
    let Term::Literal(x) = t else {
        bail!("literal expected")
    };
    let ty = x.datatype();
    if ty == xsd::STRING {
        return Ok(json!(x.value()));
    }
    ensure!(
        ty == xsd::INTEGER || ty == xsd::BOOLEAN || ty == iri("json").as_ref(),
        "unexpected datatype"
    );
    Ok(serde_json::from_str(x.value())?)
}

fn reference(id: &str) -> NamedNode {
    let name = if id.starts_with("class:") {
        "concepts"
    } else if id.contains('@') {
        "predicates"
    } else {
        "entities"
    };
    node(name, id)
}

fn encode(table: &str, row: &J) -> Result<HashSet<Quad>> {
    let id = node(table, string(&row["id"]));
    let g = graph(table);
    let mut set = HashSet::new();
    let mut put = |p: &str, o: Term| {
        set.insert(Quad::new(id.clone(), iri(p), o, g.clone()));
    };
    for (key, v) in row.as_object().context("record")? {
        if table == "assertions" && key == "body" {
            for (attr, v) in v.as_object().context("body")? {
                put(&format!("body:{attr}"), value(v).into());
            }
        } else {
            put(&format!("field:{key}"), value(v).into());
        }
    }
    match table {
        "assertions" => {
            let b = &row["body"];
            put(
                "link:subject",
                node("entities", string(&b["subject_id"])).into(),
            );
            put(
                "link:predicate",
                node("predicates", &proof::predicate(b)).into(),
            );
            if let Some(obj) = b["object"]["id"].as_str() {
                put("link:object", reference(obj).into());
            }
        }
        "relations" => {
            for key in ["src", "dst"] {
                put(&format!("link:{key}"), reference(string(&row[key])).into());
            }
        }
        "attempts" | "certificates" => put(
            "link:subject",
            node("entities", string(&row["subject"])).into(),
        ),
        "observations" | "events" => {
            put(
                "link:assertion",
                node("assertions", string(&row["assertion"])).into(),
            );
            if table == "events" {
                put(
                    "link:effective",
                    Literal::from(timestamp(&row["effective"])?).into(),
                );
            } else {
                put(
                    "link:evidence",
                    node("evidence", string(&row["evidence"])).into(),
                );
            }
        }
        "evidence" => put(
            "link:version",
            node("versions", string(&row["version"])).into(),
        ),
        "versions" => put(
            "link:source",
            node("sources", string(&row["source"])).into(),
        ),
        "research" | "cached" => {
            let key = if table == "research" {
                "facts"
            } else {
                "proof"
            };
            for fact in row[key].as_array().context("stored proof")? {
                put(
                    "link:depends",
                    node("sources", string(&fact["source"])).into(),
                );
            }
        }
        _ => (),
    }
    Ok(set)
}

fn decode(table: &str, quads: &HashSet<Quad>) -> Result<J> {
    let mut doc = json!({});
    for quad in quads {
        let pred = quad.predicate.as_str();
        let (object, key) = if let Some(field) = pred.strip_prefix("urn:exp001:field:") {
            (&mut doc, field)
        } else if let Some(field) = pred.strip_prefix("urn:exp001:body:") {
            ensure!(table == "assertions");
            (&mut doc["body"], field)
        } else {
            continue;
        };
        object[key] = decode_value(&quad.object)?;
    }
    ensure!(
        doc["id"].is_string() && encode(table, &doc)? == *quads,
        "invalid RDF record or link in {table}"
    );
    Ok(doc)
}

pub fn quads(tx: &Transaction, table: &str, id: &NamedNode) -> Result<HashSet<Quad>> {
    Ok(tx
        .quads_for_pattern(
            Some(id.as_ref().into()),
            None,
            None,
            Some(graph(table).as_ref().into()),
        )
        .collect::<Result<_, _>>()?)
}

pub fn read(tx: &Transaction, table: &str, id: &NamedNode) -> Result<J> {
    decode(table, &quads(tx, table, id)?)
}

pub fn exists(tx: &Transaction, table: &str, id: &NamedNode) -> Result<bool> {
    Ok(tx
        .quads_for_pattern(
            Some(id.as_ref().into()),
            Some(iri("field:id").as_ref()),
            None,
            Some(graph(table).as_ref().into()),
        )
        .next()
        .transpose()?
        .is_some())
}

pub fn remove(tx: &mut Transaction, table: &str, id: &NamedNode) -> Result<()> {
    let qs = quads(tx, table, id)?;
    ensure!(!qs.is_empty());
    for q in &qs {
        tx.remove(q);
    }
    Ok(())
}

pub fn put(tx: &mut Transaction, table: &str, row: &J) -> Result<()> {
    let id = string(&row["id"]);
    let encoded = encode(table, row)?;
    let old = quads(tx, table, &node(table, id))?;
    if !old.is_empty() {
        ensure!(old == encoded, "immutable key collision in {table}");
        return Ok(());
    }
    if table == "sources" {
        ensure!(
            !exists(tx, "erased", &node("erased", &sha(id.as_bytes())))?,
            "erased source"
        );
    }
    if matches!(table, "research" | "cached") {
        for quad in &encoded {
            if quad.predicate == iri("link:depends") {
                let Term::NamedNode(ref source) = quad.object else {
                    bail!("source expected")
                };
                ensure!(exists(tx, "sources", source)?, "erased dependency");
            }
        }
    }
    for q in &encoded {
        tx.insert(q);
    }
    Ok(())
}

pub fn write(tx: &mut Transaction, tables: &J, k: Option<i64>) -> Result<()> {
    for table in TABLES {
        if let Some(rows) = tables[table].as_array() {
            for row in rows {
                if k.is_none_or(|k| row["at"].as_i64().unwrap_or(1) == k) {
                    put(tx, table, row)?;
                }
            }
        }
    }
    Ok(())
}

pub fn stage(store: &Store, tables: &J, k: i64, p: &J) -> Result<()> {
    let mut tx = store.start_transaction()?;
    write(&mut tx, tables, Some(k))?;
    seal(&mut tx, k, p)?;
    tx.commit()?;
    Ok(())
}

pub fn seal(tx: &mut Transaction, k: i64, p: &J) -> Result<()> {
    let id = format!("K{k}");
    put(
        tx,
        "journal",
        &json!({"id":id,"at":p["snapshots"][&id],"policy":hash(p)}),
    )
}

// Reconstruct only from the named graphs, including empty tables.
// Every derived link must match the fields that generated it.
pub fn export(store: &Store) -> Result<J> {
    let tx = store.start_transaction()?;
    let mut out = json!({});
    for table in TABLES {
        let mut groups = HashMap::new();
        for q in tx.quads_for_pattern(None, None, None, Some(graph(table).as_ref().into())) {
            let q = q?;
            groups
                .entry(q.subject.clone())
                .or_insert_with(HashSet::new)
                .insert(q);
        }
        let mut rows = groups
            .values()
            .map(|qs| decode(table, qs))
            .collect::<Result<Vec<_>>>()?;
        rows.sort_by(|a, b| string(&a["id"]).cmp(string(&b["id"])));
        out[table] = json!(rows);
    }
    Ok(out)
}

pub fn digests(tables: &J) -> J {
    let mut result = json!({});
    for table in TABLES {
        result[table] =
            json!({"count":tables[table].as_array().unwrap().len(),"sha256":hash(&tables[table])});
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip_rejects_missing_or_forged_link() -> Result<()> {
        let r = json!({"id":"id:/?~", "body":{"subject_id":"дело","predicate_id":"uses","predicate_version":1,
            "object":{"id":"entity:a","kind":"entity_ref"},"event_at":null,"qualifiers":{}}, "at":1});
        let mut set = encode("assertions", &r)?;
        assert_eq!(decode("assertions", &set)?, r);
        set.retain(|q| q.predicate != iri("link:object"));
        assert!(decode("assertions", &set).is_err());
        set.insert(Quad::new(
            node("assertions", "id:/?~"),
            iri("link:object"),
            node("entities", "other"),
            graph("assertions"),
        ));
        assert!(decode("assertions", &set).is_err());
        Ok(())
    }
}

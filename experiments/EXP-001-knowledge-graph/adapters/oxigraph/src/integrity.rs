//! D0 links are typed by the referring field. A well-formed IRI alone is insufficient.
use crate::rdf::{exists, node, read};
use anyhow::{Context, Result, bail, ensure};
use kg_core::{J, model::Observation, proof};
use oxigraph::{model::NamedNode, store::Transaction};

pub struct Link {
    pub predicate: &'static str,
    table: &'static str,
    pub target: NamedNode,
}

fn key(value: &J) -> Result<&str> {
    value
        .as_str()
        .filter(|s| !s.is_empty())
        .context("integrity: missing reference")
}

// Encoding, validation on insert and round-trip verification share this mapping.
pub fn links(table: &str, row: &J) -> Result<Vec<Link>> {
    let mut out = Vec::new();
    let mut add = |predicate, table, id: &J| -> Result<()> {
        out.push(Link {
            predicate,
            table,
            target: node(table, key(id)?),
        });
        Ok(())
    };
    match table {
        "entities" if !row["parent"].is_null() => {
            ensure!(row["parent"] != row["id"], "integrity: self parent");
            add("parent", "entities", &row["parent"])?;
        }
        "archive" => add("subject", "entities", &row["id"])?,
        "relations" => {
            let (src, dst) = match key(&row["kind"])? {
                "instance_of" | "part_of" | "related_to" => ("entities", "concepts"),
                "subclass_of" => ("concepts", "concepts"),
                "subproperty_of" => ("predicates", "predicates"),
                _ => bail!("integrity: unknown relation"),
            };
            ensure!(row["src"] != row["dst"], "integrity: self relation");
            add("src", src, &row["src"])?;
            add("dst", dst, &row["dst"])?;
        }
        "assertions" => {
            let b = &row["body"];
            add("subject", "entities", &b["subject_id"])?;
            let pred = key(&b["predicate_id"])?;
            let version = b["predicate_version"]
                .as_u64()
                .context("integrity: predicate version")?;
            add(
                "predicate",
                "predicates",
                &J::String(format!("{pred}@{version}")),
            )?;
            let obj = &b["object"];
            match key(&obj["kind"])? {
                "entity_ref" => add("object", "entities", &obj["id"])?,
                "concept_ref" => add("object", "concepts", &obj["id"])?,
                "quantity" => (),
                _ => bail!("integrity: unknown object kind"),
            }
        }
        "versions" => add("source", "sources", &row["source"])?,
        "evidence" => add("version", "versions", &row["version"])?,
        "observations" => {
            add("assertion", "assertions", &row["assertion"])?;
            add("evidence", "evidence", &row["evidence"])?;
        }
        "events" => {
            add("assertion", "assertions", &row["assertion"])?;
            if !row["replacement"].is_null() {
                add("replacement", "assertions", &row["replacement"])?;
            }
        }
        "attempts" | "certificates" => {
            add("subject", "entities", &row["subject"])?;
            if table == "certificates" {
                add("predicate", "predicates", &row["predicate"])?;
                for item in row["items"]
                    .as_array()
                    .context("integrity: certificate items")?
                {
                    add("item", "entities", item)?;
                }
            }
        }
        "research" | "cached" => {
            for fact in facts(table, row)? {
                add("depends", "sources", &fact["source"])?;
            }
        }
        _ => (),
    }
    Ok(out)
}

fn facts<'a>(table: &str, row: &'a J) -> Result<&'a [J]> {
    let field = if table == "research" {
        "facts"
    } else {
        "proof"
    };
    Ok(row[field].as_array().context("integrity: missing proof")?)
}

fn lookup(tx: &Transaction, table: &str, id: &J) -> Result<J> {
    let target = node(table, key(id)?);
    ensure!(exists(tx, table, &target)?, "integrity: missing {table}");
    read(tx, table, &target)
}

fn check_proof(tx: &Transaction, table: &str, row: &J) -> Result<()> {
    let access = key(&row["access"])?;
    let proof = facts(table, row)?;
    if table == "cached" {
        check_cache(tx, row, access, proof.is_empty())?;
    }
    for fact in proof {
        // Follow stored references, never the set of IDs supplied by the caller.
        let obs = lookup(tx, "observations", &fact["observation"])?;
        let assertion = lookup(tx, "assertions", &obs["assertion"])?;
        let evidence = lookup(tx, "evidence", &obs["evidence"])?;
        let version = lookup(tx, "versions", &evidence["version"])?;
        let source = lookup(tx, "sources", &version["source"])?;
        let b = &assertion["body"];
        ensure!(
            b["access_scope"] == access
                && source["access"] == access
                && (table != "cached" || b["subject_id"] == row["subject"]),
            "integrity: proof scope"
        );
        key(&source["origin"])?;
        let canonical = proof::link(&Observation {
            assertion,
            obs,
            evidence,
            version,
            source,
        });
        ensure!(*fact == canonical, "integrity: inconsistent proof");
    }
    Ok(())
}

// An assessment can also contain a path, a completeness certificate or a
// reference to a prior search, including when the observation list is empty.
fn check_cache(tx: &Transaction, row: &J, access: &str, empty: bool) -> Result<()> {
    let cert = &row["certificate"];
    if empty {
        ensure!(
            !matches!(
                row["status"].as_str(),
                Some("SATISFIED" | "PARTIAL" | "CONFLICT")
            ) && (row["status"] != "EXPLICIT_NEGATIVE" || !cert.is_null()),
            "integrity: missing witness"
        );
    }
    if !cert.is_null() {
        ensure!(
            cert["access"] == access
                && cert["subject"] == row["subject"]
                && lookup(tx, "certificates", &cert["id"])? == *cert,
            "integrity: certificate"
        );
    }
    for edge in row["edges"].as_array().context("integrity: edges")? {
        let r = lookup(tx, "relations", &edge["id"])?;
        ensure!(
            r["access"] == access && r["state"] == "approved" && r["version"] == edge["version"],
            "integrity: edge"
        );
    }
    for part in row["parts"].as_array().context("integrity: parts")? {
        if !part["attempt"].is_null() {
            let a = lookup(tx, "attempts", &part["attempt"])?;
            ensure!(
                a["access"] == access
                    && a["subject"] == row["subject"]
                    && a["part"] == part["part"],
                "integrity: attempt"
            );
        }
    }
    Ok(())
}

pub fn check(tx: &Transaction, table: &str, row: &J, links: &[Link]) -> Result<()> {
    for link in links {
        if !exists(tx, link.table, &link.target)? {
            if link.predicate == "depends" {
                bail!("erased dependency");
            }
            bail!("integrity: missing {}", link.predicate);
        }
    }
    match table {
        "cached" | "research" => check_proof(tx, table, row)?,
        "assertions" => {
            let b = &row["body"];
            let subject = read(tx, "entities", &node("entities", key(&b["subject_id"])?))?;
            let pred = read(tx, "predicates", &node("predicates", &proof::predicate(b)))?;
            let kind = if b["object"]["kind"] == "quantity" {
                "quantity"
            } else {
                "reference"
            };
            ensure!(
                subject["kind"] == pred["subject"] && pred["object"] == kind,
                "integrity: predicate signature"
            );
        }
        _ => (),
    }
    Ok(())
}

use crate::{J, json, proof, store::TABLES, string};
use anyhow::{Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

pub const LABELS: [&str; 13] = [
    "Term",
    "Term",
    "Term",
    "Relation",
    "Assertion",
    "Source",
    "Version",
    "Evidence",
    "Observation",
    "Event",
    "Attempt",
    "Certificate",
    "Archive",
];

pub const LINKS: [(&str, &str, &str); 11] = [
    ("About", "Assertion", "Term"),
    ("RefersTo", "Assertion", "Term"),
    ("PredicateOf", "Assertion", "Term"),
    ("Observed", "Observation", "Assertion"),
    ("BasedOn", "Observation", "Evidence"),
    ("InVersion", "Evidence", "Version"),
    ("FromSource", "Version", "Source"),
    ("Arc", "Term", "Term"),
    ("Changes", "Event", "Assertion"),
    ("Archived", "Archive", "Term"),
    ("Certifies", "Certificate", "Term"),
];

pub fn labels() -> BTreeSet<&'static str> {
    LABELS.into_iter().collect()
}

pub fn stage(tables: &J, k: i64) -> J {
    let mut docs = json!({});
    for bucket in TABLES {
        docs[bucket] = json!(
            tables[bucket]
                .as_array()
                .unwrap()
                .iter()
                .filter(|r| r["at"].as_i64().unwrap_or(1) == k)
                .collect::<Vec<_>>()
        );
    }
    docs
}

#[derive(Default)]
pub struct Projection {
    pub nodes: BTreeMap<&'static str, Vec<J>>,
    pub edges: BTreeMap<&'static str, Vec<J>>,
}

// Epoch bounds match proof::validity for a possibly imprecise [from,to) interval.
// Keep both the possible and certain range so the DB cannot drop counterevidence.
fn arc(row: &J) -> J {
    let mut first = -9_000_000_000_000_i64;
    let mut last = -first;
    let (mut certain_start, mut certain_end) = (first, last);
    let mut unknown = false;
    for side in ["from", "to"] {
        let b = &row["valid_time"][side];
        if b.is_null() {
            continue;
        }
        if b["precision"] == "unknown" {
            unknown = true;
            continue;
        }
        let lo = crate::timestamp(&b["from"]).expect("validated date");
        let hi = crate::timestamp(&b["to"]).expect("validated date") - 1;
        assert!(lo <= hi);
        if side == "from" {
            first = lo;
            certain_start = hi;
        } else {
            last = hi;
            certain_end = lo;
        }
    }
    json!({"code":row["id"],"src":row["src"],"dst":row["dst"],"kind":row["kind"],
      "version":row["version"],"pos":row["at"],"acl":row["access"],"scope":row["scope"],
      "eligible":row["state"]=="approved" && matches!(row["kind"].as_str(),Some("instance_of"|"subclass_of"|"subproperty_of")),
      "earliest":first,"latest":last,"certain_start":certain_start,"certain_end":certain_end,"unknown":unknown})
}

impl Projection {
    pub fn new(tables: &J, with_doc: bool) -> Self {
        let mut graph = Self::default();
        for (bucket, label) in TABLES.into_iter().zip(LABELS) {
            for row in tables[bucket].as_array().into_iter().flatten() {
                let id = &row["id"];
                let mut node = json!({"code":id,"bucket":bucket});
                if with_doc {
                    node["doc"] = json!(row.to_string());
                }
                if row["at"].is_number() {
                    node["pos"] = row["at"].clone();
                }
                if matches!(bucket, "attempts" | "certificates" | "events") {
                    node["acl"] = row["access"].clone();
                }
                if matches!(bucket, "attempts" | "certificates") {
                    node["subject"] = row["subject"].clone();
                }
                if bucket == "events" {
                    node["kind"] = row["kind"].clone();
                    if !row["effective"].is_null() {
                        node["effective"] =
                            json!(crate::timestamp(&row["effective"]).expect("event time"));
                    }
                }
                if bucket == "entities" {
                    node["kind"] = row["kind"].clone();
                }
                let mut edge = |kind, src: &J, dst: &J| {
                    graph
                        .edges
                        .entry(kind)
                        .or_default()
                        .push(json!({"src":src,"dst":dst,"code":id,"props": if kind=="Arc" {arc(row)} else {json!({"code":id})}}));
                };
                match bucket {
                    "assertions" => {
                        let b = &row["body"];
                        node["acl"] = b["access_scope"].clone();
                        node["verb"] = json!(proof::predicate(b));
                        edge("About", id, &b["subject_id"]);
                        edge("PredicateOf", id, &node["verb"]);
                        if b["object"]["id"].is_string() {
                            edge("RefersTo", id, &b["object"]["id"]);
                        }
                    }
                    "observations" => {
                        edge("Observed", id, &row["assertion"]);
                        edge("BasedOn", id, &row["evidence"]);
                    }
                    "sources" => node["acl"] = row["access"].clone(),
                    "evidence" => edge("InVersion", id, &row["version"]),
                    "versions" => edge("FromSource", id, &row["source"]),
                    "events" => edge("Changes", id, &row["assertion"]),
                    "certificates" => edge("Certifies", id, &row["subject"]),
                    "relations" => edge("Arc", &row["src"], &row["dst"]),
                    "archive" => {
                        node["edition"] = row["snapshot"].clone();
                        node["growth"] = row["growth"].clone();
                        edge("Archived", id, id);
                    }
                    _ => {}
                }
                graph.nodes.entry(label).or_default().push(node);
            }
        }
        graph
    }

    // Compare multisets, including both endpoint labels. A count alone allows rewired edges.
    pub fn check(&self, nodes: Vec<J>, edges: Vec<J>) -> Result<J> {
        let mut want_nodes = vec![];
        let mut want_edges = vec![];
        for (label, rows) in &self.nodes {
            for n in rows {
                want_nodes.push(json!([
                    label,
                    n["code"],
                    n["bucket"],
                    n["acl"],
                    n["verb"],
                    n["edition"],
                    n["growth"],
                    n["pos"],
                    n["kind"],
                    n["subject"],
                    n["effective"]
                ]));
            }
        }
        for (kind, src, dst) in LINKS {
            for r in self.edges.get(kind).into_iter().flatten() {
                want_edges.push(json!([kind, src, r["src"], dst, r["dst"], r["props"]]));
            }
        }
        let check = |mut found: Vec<J>, mut want: Vec<J>, name: &str| -> Result<J> {
            found.sort_by_cached_key(J::to_string);
            want.sort_by_cached_key(J::to_string);
            ensure!(
                found == want,
                "{name} projection mismatch ({} vs {})",
                found.len(),
                want.len()
            );
            Ok(json!({"count":found.len(),"sha256":crate::hash(&J::Array(found))}))
        };
        Ok(
            json!({"nodes":check(nodes,want_nodes,"nodes")?, "edges":check(edges,want_edges,"edges")?}),
        )
    }
}

pub fn rows(tables: &J) -> Result<J> {
    let mut result = json!({});
    for name in TABLES {
        let mut data: Vec<_> = tables[name].as_array().unwrap().iter().collect();
        data.sort_by_key(|r| string(&r["id"]));
        ensure!(
            data.windows(2).all(|pair| pair[0]["id"] != pair[1]["id"]),
            "duplicate key {name}"
        );
        result[name] = json!({"count":data.len(),"sha256":crate::hash(&json!(data))});
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_counts_do_not_hide_a_rewired_edge() {
        let docs = json!({"relations":[{"id":"r","src":"a","dst":"b","at":1,"version":1,
             "state":"approved","kind":"subclass_of","access":"public_fixture","scope":"D0"}]});
        let graph = Projection::new(&docs, false);
        let nodes = vec![json!([
            "Relation",
            "r",
            "relations",
            null,
            null,
            null,
            null,
            1,
            null,
            null,
            null
        ])];
        let props = arc(&docs["relations"][0]);
        let correct = json!(["Arc", "Term", "a", "Term", "b", props]);
        let reversed = json!(["Arc", "Term", "b", "Term", "a", props]);
        assert!(graph.check(nodes.clone(), vec![correct.clone()]).is_ok());
        for (key, value) in props.as_object().unwrap() {
            let mut changed = correct.clone();
            changed[5][key] = match value {
                J::Bool(b) => json!(!b),
                J::Number(n) => json!(n.as_i64().unwrap() + 1),
                _ => json!("other"),
            };
            assert!(graph.check(nodes.clone(), vec![changed]).is_err(), "{key}");
        }
        let mut changed = nodes.clone();
        changed[0][7] = json!(2);
        assert!(graph.check(changed, vec![correct]).is_err());
        assert!(graph.check(nodes, vec![reversed]).is_err());
    }

    #[test]
    fn snapshot_partition_is_disjoint() {
        let mut docs = json!({});
        for bucket in TABLES {
            docs[bucket] = json!([]);
        }
        docs["events"] = json!([{"id":"first","at":1},{"id":"late","at":2}]);
        docs["archive"] = json!([{"id":"company:C1"}]);
        let k1 = stage(&docs, 1);
        let k2 = stage(&docs, 2);
        assert_eq!(k1["events"], json!([{"id":"first","at":1}]));
        assert_eq!(k2["events"], json!([{"id":"late","at":2}]));
        assert_eq!(k1["archive"], docs["archive"]);
        assert_eq!(k2["archive"], json!([]));
    }
}

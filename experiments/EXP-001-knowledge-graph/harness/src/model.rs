use crate::{J, proof};
use std::collections::{BTreeMap, BTreeSet};

pub const TABLES: [&str; 13] = [
    "entities",
    "concepts",
    "predicates",
    "relations",
    "assertions",
    "sources",
    "versions",
    "evidence",
    "observations",
    "events",
    "attempts",
    "certificates",
    "archive",
];

pub struct Observation {
    pub assertion: J,
    pub obs: J,
    pub evidence: J,
    pub version: J,
    pub source: J,
}
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Edge {
    pub id: String,
    pub version: i64,
}

#[derive(Default)]
pub struct Paths {
    pub known: BTreeMap<(String, String, String), Vec<Edge>>,
    pub uncertain: BTreeSet<(String, String, String)>,
    pub incomplete: BTreeSet<(String, String)>,
}
pub struct Slice {
    pub known: bool,
    pub rows: Vec<Observation>,
    pub attempts: Vec<J>,
    pub certificates: Vec<J>,
    pub paths: Paths,
}

pub fn roots(rows: &[Observation], q: &J, policy: &J, semantic: bool) -> Vec<String> {
    // B0 may traverse only for the shared safety guard.
    let both = ["positive", "negative"].iter().all(|polarity| {
        rows.iter()
            .any(|r| r.assertion["body"]["polarity"] == *polarity)
    });
    if !semantic && !both {
        return vec![];
    }
    let mut roots = BTreeSet::new();
    let requested = proof::predicate(q);
    let negative_predicates: BTreeSet<_> = rows
        .iter()
        .map(|row| &row.assertion["body"])
        .filter(|b| b["polarity"] == "negative")
        .map(proof::predicate)
        .collect();
    let class_denial = rows
        .iter()
        .any(|r| r.assertion["body"]["quantifier"] == "none");
    for row in rows {
        let body = &row.assertion["body"];
        if body["modality"] != policy["default_modality"]
            || body["qualifiers"]["scope"] != q["scope"]
        {
            continue;
        }
        if body["polarity"] == "positive" {
            let pred = proof::predicate(body);
            if (semantic && pred != requested) || negative_predicates.iter().any(|neg| neg != &pred)
            {
                roots.insert(pred);
            }
            if class_denial || (semantic && q["target"]["kind"] == "concept_ref") {
                if let Some(id) = body["object"]["id"].as_str() {
                    roots.insert(id.to_owned());
                }
            }
        } else if body["quantifier"] == "none" {
            if let Some(id) = q["target"]["id"].as_str().filter(|v| *v != "*") {
                roots.insert(id.to_owned());
            }
        }
    }
    roots.into_iter().collect()
}

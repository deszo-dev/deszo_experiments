//! Shared D0 operation inputs and registry guard. No expected answers.
use crate::{J, json, string};
use std::collections::BTreeSet;
pub fn package(tables: &J, subject: &str) -> J {
    let mut data = json!({});
    for name in [
        "assertions",
        "observations",
        "evidence",
        "versions",
        "sources",
    ] {
        data[name] = json!(
            tables[name]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| {
                    let linked = |from: &str, key: &str| {
                        data[from]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|r| r[key] == row["id"])
                    };
                    match name {
                        "assertions" => row["body"]["subject_id"] == subject,
                        "observations" => data["assertions"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .any(|a| a["id"] == row["assertion"]),
                        "evidence" => linked("observations", "evidence"),
                        "versions" => linked("evidence", "version"),
                        _ => linked("versions", "source"),
                    }
                })
                .collect::<Vec<_>>()
        );
    }
    data
}

pub fn query(queries: &[J], subject: &str) -> J {
    queries
        .iter()
        .find(|q| q["subject_id"] == subject && q["snapshot"] == 1)
        .unwrap()
        .clone()
}

pub fn valid_edge(rows: &[J], src: &str, dst: &str, max: usize) -> bool {
    if !(1..=16).contains(&max) {
        return false;
    }
    let mut seen = BTreeSet::new();
    let mut todo = vec![dst];
    while let Some(id) = todo.pop() {
        if id == src {
            return false;
        }
        if seen.insert(id) {
            for r in rows.iter().filter(|r| {
                r["state"] == "approved" && r["kind"] == "subclass_of" && r["src"] == id
            }) {
                todo.push(string(&r["dst"]));
            }
        }
    }
    true
}

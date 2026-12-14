pub mod assess;
pub mod bench;
pub mod model;
pub mod probes;
pub mod proof;
pub mod review;
pub mod search;
#[cfg(test)]
mod tests;
use anyhow::{Result, ensure};
use chrono::DateTime;
use serde::Deserialize;
pub use serde_json::{Value as J, json};
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    pub tables: J,
    pub queries: Vec<J>,
    pub policy: J,
}

pub fn string(v: &J) -> &str {
    v.as_str().expect("D0 schema string")
}
pub fn timestamp(v: &J) -> Result<i64> {
    Ok(DateTime::parse_from_rfc3339(string(v))?.timestamp())
}
pub fn sha(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
pub fn canonical(v: &J) -> String {
    v.to_string().nfc().collect()
}
pub fn hash(v: &J) -> String {
    sha(canonical(v).as_bytes())
}

pub fn validate(batch: &Batch) -> Result<()> {
    let p = &batch.policy;
    ensure!(p["revision"] == "0.1.0" && p["ruleset"] == "R@2");
    for a in batch.tables["assertions"].as_array().unwrap() {
        let body = &a["body"];
        let key = format!("{}\0{}", string(&p["assertion_namespace"]), canonical(body));
        ensure!(sha(key.as_bytes()) == a["id"], "assertion key mismatch");
    }
    for o in batch.tables["observations"].as_array().unwrap() {
        ensure!(
            hash(&json!(["D0", o["check_id"], o["assertion"], o["evidence"]])) == o["id"],
            "observation key mismatch"
        );
    }
    for q in &batch.queries {
        let mut key = q.clone();
        key.as_object_mut().unwrap().remove("id");
        ensure!(hash(&key) == q["id"], "requirement key mismatch");
    }
    Ok(())
}

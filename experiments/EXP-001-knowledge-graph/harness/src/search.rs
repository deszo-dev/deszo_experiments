use crate::{J, assess::Decision, hash, json, string, timestamp};
use anyhow::Result;

fn compatible(a: &J, q: &J, p: &J, part: &str, now: i64) -> Result<&'static str> {
    // In P1, A1 and A2 are partitions of A. All other D0 parts
    // are whole sources. A local label alone cannot authorize reuse.
    let source = match part {
        "A1" | "A2" => "A",
        name => name,
    };
    if a["source"] != source {
        return Ok("SOURCE_MISMATCH");
    }
    let age = now - timestamp(&a["finished"])?;
    let search = &p["search"];
    if age < 0 || age >= search["attempt_ttl_seconds"].as_i64().unwrap() {
        return Ok("TTL_EXPIRED");
    }
    if q["channel"] == "web" {
        let key = hash(&json!([
            "web:v1",
            q["query"],
            q["language"],
            "RU",
            "default",
            "rank:v1"
        ]));
        if a["fingerprint"] != key || a["bounds"] != json!([0, 10]) {
            return Ok("QUERY_MISMATCH");
        }
    } else if !a["items"].as_array().unwrap().contains(&json!(part)) {
        return Ok("ATTEMPT_MISMATCH");
    }
    let mut expected = json!({"policy":p["revision"],"ontology":p["ontology"],"rules":p["ruleset"],
                             "modality":p["default_modality"],"polarity":"positive"});
    for key in [
        "subject_id",
        "predicate_id",
        "predicate_version",
        "scope",
        "target",
        "as_of",
        "access",
        "minimum",
        "coverage",
        "threshold",
        "required",
        "historical",
        "catalog",
    ] {
        expected[key] = q[key].clone();
    }
    if a["key"] != expected {
        return Ok("ATTEMPT_MISMATCH");
    }
    if a["result"] == "FAILED" {
        return Ok(if age < search["retry_backoff_seconds"].as_i64().unwrap() {
            "BACKOFF"
        } else {
            "RETRY"
        });
    }
    if a["completed"] != true || a["outcome"] != "NOT_FOUND_WITHIN_SCOPE" {
        return Ok("INCOMPLETE_ATTEMPT");
    }
    if q["versions"][part].is_null() || a["version"].is_null() {
        return Ok("VERSION_UNKNOWN");
    }
    if q["versions"][part] != a["version"] {
        return Ok("VERSION_CHANGED");
    }
    Ok(if q["channel"] == "catalog" {
        "SUBSET_VERIFIED"
    } else {
        "REUSE_ATTEMPT"
    })
}

pub fn finish(d: Decision, q: &J, p: &J, attempts: &[J]) -> Result<J> {
    let k = format!("K{}", q["snapshot"]);
    let now = timestamp(&p["snapshots"][&k])?;
    let need = !p["search"]["covered_statuses"]
        .as_array()
        .unwrap()
        .contains(&json!(d.status));
    let mut actions = Vec::new();
    let mut held = Vec::new();
    let mut sent = Vec::new();
    let mut budget = q["budget"].as_u64().unwrap();
    let mut reason = d.reason;
    let mut dispatch = String::from("NONE");
    if need {
        for part in q["parts"].as_array().unwrap().iter().map(string) {
            let mut why = d.reason;
            let mut attempt = J::Null;
            let mut action = "SEND";
            if matches!(why, "TRUNCATED" | "IDENTITY") {
                action = "DEFER_LOCAL";
            } else {
                for a in attempts.iter().filter(|x| {
                    x["channel"] == q["channel"] && x["part"] == part && x["result"] != "FOUND"
                }) {
                    let outcome = compatible(a, q, p, part, now)?;
                    if attempt.is_null()
                        || why == "SOURCE_MISMATCH"
                        || matches!(outcome, "SUBSET_VERIFIED" | "REUSE_ATTEMPT")
                    {
                        why = outcome;
                        attempt = a["id"].clone();
                    }
                    if matches!(
                        outcome,
                        "VERSION_CHANGED" | "VERSION_UNKNOWN" | "SUBSET_VERIFIED" | "REUSE_ATTEMPT"
                    ) {
                        break;
                    }
                }
                if matches!(why, "SUBSET_VERIFIED" | "REUSE_ATTEMPT") {
                    action = "HOLD";
                    held.push(part);
                } else if why == "BACKOFF" {
                    action = "DEFER_RETRY";
                } else if budget == 0 {
                    action = "DEFER_BUDGET";
                    why = "BUDGET";
                } else {
                    budget -= 1;
                    sent.push(part);
                }
            }
            reason = why;
            if action.starts_with("DEFER_") {
                dispatch = action.into();
            }
            actions.push(json!({"part":part,"action":action,"reason":why,"attempt":attempt}));
        }
        if !sent.is_empty() {
            dispatch = format!("SEND_{}", sent.join("+"));
            if !held.is_empty() {
                reason = "PARTIAL_REUSE";
            }
        } else if held.len() == actions.len() {
            let group = if held == ["A1", "A2"] {
                "A".into()
            } else {
                held.join("+")
            };
            dispatch = format!("HOLD_{group}");
        }
    }
    let reason = if reason == "PARTIAL_REUSE" {
        format!("REUSE_{}_ONLY", held.join("+"))
    } else {
        reason.into()
    };
    let fallback = q["projection"]
        .as_i64()
        .is_some_and(|v| v < q["snapshot"].as_i64().unwrap());
    let gap = if d.gap.is_empty() {
        J::Null
    } else {
        json!({"kind":d.gap,"subject":q["subject_id"],
        "predicate":crate::proof::predicate(q),"target":q["target"],"scope":q["scope"],"missing":d.missing,
        "deficit":d.deficit,"reason":d.reason})
    };
    let rules: Vec<_> = d
        .rules
        .iter()
        .map(|r| json!({"id":r,"version":1}))
        .collect();
    let mut a = json!({"requirement":q["id"],"subject":q["subject_id"],"snapshot":k,"as_of":q["as_of"],
       "access":q["access"],"policy":p["revision"],"ontology":p["ontology"],"ruleset":p["ruleset"],
       "status":d.status,"fact_reason":d.reason,"reason":reason,"need_search":need,
       "dispatch":dispatch,"parts":actions,"proof":d.proof,"edges":d.edges,"rules":rules,
       "certificate":d.certificate,"gap":gap,"fallback":fallback});
    a["id"] = json!(hash(&a));
    Ok(a)
}

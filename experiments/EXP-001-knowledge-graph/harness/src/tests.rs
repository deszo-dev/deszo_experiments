use super::*;
use store::{Observation, Slice};

fn observe(pred: &str, negative: bool) -> Observation {
    let content = if negative { "Нет" } else { "Да" };
    let checksum = sha(content.as_bytes());
    let vid = hash(&json!([pred, checksum]));
    let locator = json!([0, content.len()]);
    let eid = hash(&json!([vid, locator, checksum]));
    Observation {
        assertion: json!({"id":pred,"body":{"predicate_id":pred,"predicate_version":1,
         "object":{"kind":"entity_ref","id":"app:42"},"quantifier":"exact",
         "polarity":if negative{"negative"}else{"positive"},"modality":"actual","qualifiers":{"scope":"plant"}}}),
        obs: json!({"id":pred,"trust":"direct_verified","observed_as_of":{"from":"2026-11-01T00:00:00Z",
           "to":"2026-11-02T00:00:00Z","precision":"day"}}),
        source: json!({"id":pred,"origin":pred}),
        version: json!({"id":vid,"content":content,"source":pred,"sha256":checksum}),
        evidence: json!({"id":eid,"locator":locator,"sha256":checksum}),
    }
}

fn example() -> (Slice, J, J) {
    let s = Slice {
        known: true,
        rows: vec![observe("child", false), observe("parent", true)],
        attempts: vec![],
        certificates: vec![],
        limit: 16,
        paths: [(
            ("predicate".into(), "child@1".into(), "parent@1".into()),
            vec!["edge-42".into()],
        )]
        .into(),
    };
    let p = json!({"default_modality":"actual","max_age_days_inclusive":90,"evidence":{"admissible":["direct_verified"]}});
    let q = json!({"predicate_id":"parent","predicate_version":1,"minimum":1,"scope":"plant",
                 "target":{"kind":"entity_ref","id":"app:42"},"coverage":"exists","as_of":"2026-12-01T00:00:00Z"});
    (s, q, p)
}

#[test]
fn derived_conflict_blocks_both_predicates() -> Result<()> {
    let (s, mut q, p) = example();
    for pred in ["parent", "child"] {
        q["predicate_id"] = json!(pred);
        for semantic in [false, true] {
            let d = assess::evaluate(&q, &p, &s, semantic)?;
            assert_eq!(d.status, "CONFLICT");
            assert_eq!(d.proof.len(), 2);
            assert_eq!(d.edges, ["edge-42"]);
        }
    }
    Ok(())
}

#[test]
fn guard_does_not_close_exact_control() -> Result<()> {
    let (mut s, q, p) = example();
    s.rows.pop();
    assert_eq!(assess::evaluate(&q, &p, &s, false)?.status, "MISSING");
    assert_eq!(assess::evaluate(&q, &p, &s, true)?.status, "SATISFIED");
    Ok(())
}

#[test]
fn invalid_utf8_boundary_cannot_supply_a_conflict() -> Result<()> {
    let (mut s, q, p) = example();
    s.rows[0].evidence["locator"][0] = json!(1);
    for semantic in [false, true] {
        assert_eq!(
            assess::evaluate(&q, &p, &s, semantic)?.status,
            "EXPLICIT_NEGATIVE"
        );
    }
    Ok(())
}

#[test]
fn invalid_version_cannot_supply_a_conflict() -> Result<()> {
    let (mut s, q, p) = example();
    s.rows[0].assertion["body"]["predicate_version"] = json!(2);
    assert_eq!(
        assess::evaluate(&q, &p, &s, true)?.status,
        "EXPLICIT_NEGATIVE"
    );
    Ok(())
}

#[test]
fn unknown_time_does_not_renew_a_fact() -> Result<()> {
    let (mut s, q, p) = example();
    s.rows.pop();
    s.rows[0].obs["observed_as_of"] = json!({"precision":"unknown","from":null,"to":null});
    assert_eq!(assess::evaluate(&q, &p, &s, true)?.status, "UNRESOLVED");
    Ok(())
}

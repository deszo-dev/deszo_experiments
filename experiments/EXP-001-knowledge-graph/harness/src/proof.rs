use crate::{J, hash, json, model::Observation, sha, string, timestamp};
use anyhow::{Result, ensure};
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Quality {
    Unrelated,
    Bad,
    Untrusted,
    Origins,
    Stale,
    Unknown,
    Fresh,
}

impl Quality {
    pub fn failure(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Unknown => ("UNRESOLVED", "UNKNOWN_TIME", "DATE"),
            Self::Stale => ("STALE", "EXPIRED_OBSERVATION", "FRESH_EVIDENCE"),
            Self::Origins => ("INSUFFICIENT_EVIDENCE", "ORIGINS", "INDEPENDENT_ORIGIN"),
            Self::Untrusted => ("INSUFFICIENT_EVIDENCE", "TRUST", "VALID_EVIDENCE"),
            Self::Bad => ("INSUFFICIENT_EVIDENCE", "BAD_LOCATOR", "VALID_EVIDENCE"),
            _ => ("MISSING", "NO_MATCH", "FACT"),
        }
    }
}

pub fn window(q: &J) -> Result<(i64, i64)> {
    let history = &q["historical"];
    if history.is_null() {
        let now = timestamp(&q["as_of"])?;
        Ok((now, now + 1))
    } else {
        let (lo, hi) = (timestamp(&history[0])?, timestamp(&history[1])?);
        ensure!(lo < hi, "empty historical interval");
        Ok((lo, hi))
    }
}

// A requested state must cover every second. For an imprecise observation
// any possible second can be the true one, so partial overlap is uncertain.
pub fn validity(body: &J, (begin, end): (i64, i64), throughout: bool) -> Result<Quality> {
    ensure!(begin < end, "empty interval");
    let mut uncertain = false;
    for (k, start) in [("from", true), ("to", false)] {
        let boundary = &body["valid_time"][k];
        if boundary.is_null() {
            continue;
        }
        if boundary["precision"] == "unknown" {
            uncertain = true;
            continue;
        }
        let lo = timestamp(&boundary["from"])?;
        let hi = timestamp(&boundary["to"])?;
        ensure!(lo < hi, "empty validity boundary");
        let impossible = if throughout {
            if start { lo > begin } else { hi - 1 < end }
        } else if start {
            lo >= end
        } else {
            hi - 1 <= begin
        };
        if impossible {
            return Ok(Quality::Unrelated);
        }
        if (start && hi - 1 > begin) || (!start && lo < end) {
            uncertain = true;
        }
    }
    Ok(if uncertain {
        Quality::Unknown
    } else {
        Quality::Fresh
    })
}

fn freshness(time: &J, q: &J, p: &J) -> Result<Quality> {
    if time["precision"] == "unknown" {
        return Ok(Quality::Unknown);
    }
    let lo = timestamp(&time["from"])?;
    let hi = timestamp(&time["to"])?;
    ensure!(hi > lo, "empty observation interval");
    let history = &q["historical"];
    let now = timestamp(&q["as_of"])?;
    let (min, max) = if history.is_null() {
        (
            now - 86400 * p["max_age_days_inclusive"].as_i64().unwrap(),
            now + 1,
        )
    } else {
        (timestamp(&history[0])?, timestamp(&history[1])?)
    };
    Ok(if lo >= min && hi <= max {
        Quality::Fresh
    } else if lo >= max {
        Quality::Unrelated
    } else if hi <= min {
        if history.is_null() {
            Quality::Stale
        } else {
            Quality::Unrelated
        }
    } else {
        Quality::Unknown
    })
}

fn check(row: &Observation, q: &J, p: &J) -> Result<Quality> {
    let b = &row.assertion["body"];
    let mut applicable = validity(b, window(q)?, true)?;
    let observed = &row.obs["observed_as_of"];
    if observed["precision"] != "unknown" {
        let interval = (timestamp(&observed["from"])?, timestamp(&observed["to"])?);
        applicable = applicable.min(validity(b, interval, false)?);
    }
    if applicable == Quality::Unrelated {
        return Ok(applicable);
    }
    let e = &row.evidence;
    let v = &row.version;
    let text = string(&v["content"]);
    let from = e["locator"][0].as_u64().unwrap() as usize;
    let to = e["locator"][1].as_u64().unwrap() as usize;
    if from >= to
        || text
            .get(from..to)
            .is_none_or(|part| sha(part.as_bytes()) != e["sha256"])
        || sha(text.as_bytes()) != v["sha256"]
        || hash(&json!([v["source"], v["sha256"]])) != v["id"]
        || hash(&json!([v["id"], e["locator"], e["sha256"]])) != e["id"]
    {
        return Ok(Quality::Bad);
    }
    if !p["evidence"]["admissible"]
        .as_array()
        .unwrap()
        .contains(&row.obs["trust"])
    {
        return Ok(Quality::Untrusted);
    }
    let time = freshness(&row.obs["observed_as_of"], q, p)?;
    Ok(if time == Quality::Unrelated {
        time
    } else {
        time.min(applicable)
    })
}

pub fn predicate(body: &J) -> String {
    format!(
        "{}@{}",
        string(&body["predicate_id"]),
        body["predicate_version"]
    )
}

pub struct Claim<'a> {
    pub body: &'a J,
    pub pred: String,
    pub neg: bool,
    pub quality: Quality,
    pub links: Vec<J>,
}

// The stored proof must match the canonical records, including the descriptive fields.
pub fn link(row: &Observation) -> J {
    let body = &row.assertion["body"];
    json!({"assertion":row.assertion["id"],"observation":row.obs["id"],
        "evidence":row.evidence["id"],"source_version":row.version["id"],
        "source":row.source["id"],"object":body["object"],"polarity":body["polarity"],
        "quantifier":body["quantifier"],"origin":row.source["origin"]})
}

pub fn candidates<'a>(rows: &'a [Observation], q: &J, p: &J) -> Result<Vec<Claim<'a>>> {
    let mut claims = Vec::new();
    let min = q["minimum"].as_u64().unwrap() as usize;
    for group in rows.chunk_by(|a, b| a.assertion["id"] == b.assertion["id"]) {
        let body = &group[0].assertion["body"];
        if body["qualifiers"]["scope"] != q["scope"] || body["modality"] != p["default_modality"] {
            continue;
        }
        let mut origins = BTreeSet::new();
        let mut quality = Quality::Unrelated;
        let mut links = Vec::new();
        for row in group {
            if !q["catalog"].is_null() && q["catalog"] != row.source["catalog"] {
                continue;
            }
            let state = check(row, q, p)?;
            quality = quality.max(state);
            if state != Quality::Fresh {
                continue;
            }
            let origin = &row.source["origin"];
            if origin.is_null() || !origins.insert(string(origin)) {
                continue;
            }
            links.push(link(row));
            if links.len() >= min {
                break;
            }
        }
        if quality == Quality::Fresh && links.len() < min {
            quality = Quality::Origins;
        }
        claims.push(Claim {
            body,
            pred: predicate(body),
            neg: body["polarity"] == "negative",
            quality,
            links,
        });
    }
    Ok(claims)
}

// Decimal strings in D0 are compared exactly. No binary floating-point rounding.
pub fn quantity(v: &J, p: &J) -> Result<(String, i128, u32)> {
    let unit = &p["units"][string(&v["unit"])];
    let value = string(&v["value"]);
    let places = value.split_once('.').map_or(0, |(_, tail)| tail.len()) as u32;
    let multiplier = string(&unit[1]).parse::<i128>()?;
    let mut scaled = value
        .replace('.', "")
        .parse::<i128>()?
        .checked_mul(multiplier)
        .ok_or_else(|| anyhow::anyhow!("unit conversion overflow"))?;
    let mut power = places;
    while power > 0 && scaled % 10 == 0 {
        scaled /= 10;
        power -= 1;
    }
    Ok((string(&unit[0]).to_owned(), scaled, power))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn compare_scaled_decimal() -> Result<()> {
        let p = json!({"units":{"kW":["power","1"],"MW":["power","1000"],"kWh":["energy","1"]}});
        let kw = quantity(&json!({"unit":"kW","value":"1.5"}), &p)?;
        assert_eq!(kw, quantity(&json!({"unit":"MW","value":"0.0015"}), &p)?);
        assert_ne!(kw, quantity(&json!({"unit":"kWh","value":"1.5"}), &p)?);
        Ok(())
    }
}

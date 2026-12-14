use crate::{
    J, hash, json,
    model::{Edge, Slice},
    proof::{Claim, Quality, candidates, predicate, quantity},
    string,
};
use anyhow::Result;
use std::collections::{BTreeMap, BTreeSet};

pub struct Decision {
    pub status: &'static str,
    pub reason: &'static str,
    pub gap: &'static str,
    pub proof: Vec<J>,
    pub edges: Vec<Edge>,
    pub rules: BTreeSet<&'static str>,
    pub certificate: J,
    pub missing: Vec<J>,
    pub deficit: u64,
}

impl Decision {
    fn new(status: &'static str, reason: &'static str, gap: &'static str) -> Self {
        Self {
            status,
            reason,
            gap,
            proof: vec![],
            edges: vec![],
            rules: BTreeSet::new(),
            certificate: J::Null,
            missing: vec![],
            deficit: 0,
        }
    }
    pub fn truncated() -> Self {
        Self::new("UNRESOLVED", "TRUNCATED", "COMPLETE_READ")
    }
    fn add(&mut self, claim: &Claim, path: &Path) {
        self.proof.extend_from_slice(&claim.links);
        self.rules.extend(&path.rules);
        for edge in &path.edges {
            if !self.edges.contains(edge) {
                self.edges.push(edge.clone());
            }
        }
    }
}

#[derive(Default)]
struct Path {
    edges: Vec<Edge>,
    rules: BTreeSet<&'static str>,
}
impl Path {
    fn extend(&mut self, other: Self) {
        self.edges.extend(other.edges);
        self.rules.extend(other.rules);
    }
}

struct Matcher<'a> {
    slice: &'a Slice,
    policy: &'a J,
    semantic: bool,
    truncated: bool,
    uncertain: bool,
    dimension: bool,
}

impl Matcher<'_> {
    fn path(&mut self, family: &str, a: &str, b: &str) -> Option<Path> {
        if a == b {
            return Some(Path::default());
        }
        let paths = &self.slice.paths;
        let key = (family.to_owned(), a.to_owned(), b.to_owned());
        let Some(edges) = paths.known.get(&key) else {
            self.truncated |= paths.incomplete.contains(&(key.0.clone(), key.1.clone()));
            self.uncertain |= paths.uncertain.contains(&key);
            return None;
        };
        let mut rules = BTreeSet::new();
        if family == "predicate" {
            rules.insert("R4");
        } else {
            if a.starts_with("class:") || edges.len() > 1 {
                rules.insert("R1");
            }
            if !a.starts_with("class:") {
                rules.insert("R2");
            }
        }
        Some(Path {
            edges: edges.clone(),
            rules,
        })
    }
    fn includes(&mut self, small: &J, big: &J) -> Option<Path> {
        if small == big {
            return Some(Path::default());
        }
        if big["kind"] != "concept_ref" {
            return None;
        }
        self.path("class", small["id"].as_str()?, big["id"].as_str()?)
    }
    // Apply the common guard before B0/B1 are allowed to close a requirement.
    fn opposition(&mut self, pos: &Claim, neg: &Claim) -> Option<Path> {
        let mut path = self.path("predicate", &pos.pred, &neg.pred)?;
        let item = &pos.body["object"];
        let denied = &neg.body["object"];
        if item != denied {
            if neg.body["quantifier"] != "none" {
                return None;
            }
            path.extend(self.includes(item, denied)?);
        }
        Some(path)
    }
    fn matches(&mut self, c: &Claim, q: &J, guard: bool) -> Result<Option<Path>> {
        let target = &q["target"];
        let item = &c.body["object"];
        let dst = predicate(q);
        let infer = self.semantic || guard;
        let mut path = Path::default();
        if c.pred != dst {
            if !infer || c.neg {
                return Ok(None);
            }
            let Some(pred) = self.path("predicate", &c.pred, &dst) else {
                return Ok(None);
            };
            path.extend(pred);
        }
        if target["id"] == "*" {
            if c.neg || c.body["quantifier"] != "exact" {
                return Ok(None);
            }
            if q["coverage"] == "known_set"
                && !q["required"].as_array().unwrap().contains(&item["id"])
            {
                return Ok(None);
            }
        } else if item != target {
            if item["kind"] == "quantity" && target["kind"] == "quantity" {
                let a = quantity(item, self.policy)?;
                let b = quantity(target, self.policy)?;
                if a.0 != b.0 {
                    self.dimension = true;
                }
                if a != b {
                    return Ok(None);
                }
                path.rules.insert("R5");
            } else if infer {
                if c.neg && c.body["quantifier"] != "none" {
                    return Ok(None);
                }
                let inclusion = if c.neg {
                    self.includes(target, item)
                } else {
                    self.includes(item, target)
                };
                let Some(class) = inclusion else {
                    return Ok(None);
                };
                path.extend(class);
                if !c.neg {
                    path.rules.insert("R3");
                }
            } else {
                return Ok(None);
            }
        }
        Ok(Some(path))
    }
}

fn certificate<'a>(q: &J, s: &'a Slice) -> Option<&'a J> {
    let name = q["catalog"].as_str()?;
    if q["target"]["id"] != "*" {
        return None;
    }
    s.certificates.iter().find(|c| {
        let mut content = (*c).clone();
        content.as_object_mut().unwrap().remove("id");
        content.as_object_mut().unwrap().remove("recorded_at");
        c["catalog"] == name
            && c["predicate"] == predicate(q)
            && c["scope"] == q["scope"]
            && c["as_of"] == q["as_of"]
            && c["version"] == q["versions"][name]
            && c["errors"] == 0
            && c["expected"] == c["checked"]
            && !c["checked"].as_array().unwrap().is_empty()
            && hash(&content) == c["id"]
    })
}

pub fn evaluate(q: &J, p: &J, s: &Slice, semantic: bool) -> Result<Decision> {
    if !s.known {
        return Ok(Decision::new("UNRESOLVED", "IDENTITY", "IDENTITY"));
    }
    let claims = candidates(&s.rows, q, p)?;
    let mut m = Matcher {
        slice: s,
        policy: p,
        semantic,
        truncated: false,
        uncertain: false,
        dimension: false,
    };
    let mut disputed = BTreeSet::new();
    let mut conflict = None;
    for (i, pos) in claims
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.neg && c.quality == Quality::Fresh)
    {
        for (j, neg) in claims
            .iter()
            .enumerate()
            .filter(|(_, c)| c.neg && c.quality == Quality::Fresh)
        {
            if let Some(mut path) = m.opposition(pos, neg) {
                let related = m.matches(pos, q, true)?.or(m.matches(neg, q, true)?);
                let Some(link) = related else { continue };
                disputed.extend([i, j]);
                let why = if path.rules.contains("R4") {
                    "PREDICATE_CONFLICT"
                } else if neg.body["quantifier"] == "none" {
                    "CLASS_CONFLICT"
                } else {
                    "OPPOSED"
                };
                path.extend(link);
                let mut d = Decision::new("CONFLICT", why, "RESOLUTION");
                d.add(pos, &path);
                d.add(neg, &Path::default());
                conflict.get_or_insert(d);
            }
        }
    }
    let mut best = Quality::Unrelated;
    let mut positives = BTreeMap::new();
    let mut negative = None;
    let mut unnamed = None;
    for (i, c) in claims.iter().enumerate() {
        if disputed.contains(&i) || c.quality == Quality::Unrelated {
            continue;
        }
        let Some(path) = m.matches(c, q, false)? else {
            continue;
        };
        if c.quality != Quality::Fresh {
            best = best.max(c.quality);
            continue;
        }
        if c.neg {
            let why = if !path.edges.is_empty() {
                "CLASS_NEGATIVE"
            } else if c.body["quantifier"] == "none" {
                "NONE_EXACT"
            } else {
                "DIRECT_NEGATIVE"
            };
            let mut d = Decision::new("EXPLICIT_NEGATIVE", why, "");
            d.add(c, &path);
            negative = Some(d);
        } else {
            // An existential witness can name the very same product as any
            // exact observation. It never supplies a distinct object ID.
            if q["coverage"] == "count"
                && (c.body["quantifier"] != "exact" || c.body["object"]["kind"] != "entity_ref")
            {
                unnamed.get_or_insert((c, path));
                continue;
            }
            let item = &c.body["object"];
            let key = item["id"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| item.to_string());
            positives.entry(key).or_insert((c, path));
        }
    }
    if m.truncated {
        return Ok(Decision::truncated());
    }
    if m.uncertain {
        return Ok(Decision::new("UNRESOLVED", "UNKNOWN_TIME", "DATE"));
    }
    if let Some(d) = conflict {
        if positives.is_empty() || q["coverage"] != "exists" {
            return Ok(d);
        }
    }
    let cert = certificate(q, s);
    if positives.is_empty() {
        if let Some(d) = negative {
            return Ok(d);
        }
        if let Some(c) = cert.filter(|c| c["items"] == json!([])) {
            let mut d = Decision::new("EXPLICIT_NEGATIVE", "CERTIFIED_EMPTY", "");
            d.certificate = c.clone();
            return Ok(d);
        }
        if let Some((claim, path)) = unnamed {
            let mut d = Decision::new("PARTIAL", "COUNT_GAP", "COUNT_DEFICIT");
            d.deficit = q["threshold"].as_u64().unwrap();
            d.add(claim, &path);
            return Ok(d);
        }
        let (status, mut why, gap) = best.failure();
        if best == Quality::Unrelated && m.dimension {
            why = "DIMENSION";
        }
        return Ok(Decision::new(status, why, gap));
    }
    let mut d = Decision::new("SATISFIED", "EXACT", "");
    for (claim, path) in positives.values() {
        d.add(claim, path);
        if q["coverage"] == "exists" {
            break;
        }
    }
    let partial = |d: &mut Decision, why, gap| {
        d.status = "PARTIAL";
        d.reason = why;
        d.gap = gap;
    };
    match string(&q["coverage"]) {
        "known_set" => {
            d.missing = q["required"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|v| !positives.contains_key(string(v)))
                .cloned()
                .collect();
            if d.missing.is_empty() {
                d.reason = "KNOWN_SET";
            } else {
                partial(&mut d, "SET_GAP", "MISSING_MEMBERS");
            }
        }
        "count" => {
            d.deficit = q["threshold"]
                .as_u64()
                .unwrap()
                .saturating_sub(positives.len() as u64);
            if d.deficit > 0 {
                partial(&mut d, "COUNT_GAP", "COUNT_DEFICIT");
            }
        }
        "exhaustive" => {
            if let Some(c) =
                cert.filter(|c| c["items"] == json!(positives.keys().collect::<Vec<_>>()))
            {
                d.certificate = c.clone();
                d.reason = "EXHAUSTIVE";
            } else {
                partial(&mut d, "UNCERTIFIED", "COMPLETENESS");
            }
        }
        _ => {
            d.reason = if q["historical"].is_array() {
                "HISTORICAL"
            } else if d.rules.contains("R5") {
                "UNIT_EQ"
            } else if d.rules.contains("R3") {
                "CLASS"
            } else if d.rules.contains("R4") {
                "SUBPROPERTY"
            } else {
                "EXACT"
            };
        }
    }
    Ok(d)
}

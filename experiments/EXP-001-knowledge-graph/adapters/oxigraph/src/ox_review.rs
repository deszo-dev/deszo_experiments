//! Included under retention so the same private application boundary is exercised.
use super::{Action, request};
use crate::{query, rdf};
use anyhow::{Result, ensure};
use kg_core::{Batch, J, json, review, string, validate};
use oxigraph::store::Store;

pub fn roundtrip(store: &Store, answers: &[J]) -> Result<usize> {
    let mut tx = store.start_transaction()?;
    for answer in answers {
        rdf::put(&mut tx, "cached", answer)?;
        let key = rdf::node("cached", string(&answer["id"]));
        ensure!(
            rdf::read(&tx, "cached", &key)? == *answer,
            "cached answer changed"
        );
    }
    drop(tx);
    ensure!(super::size(&store.start_transaction()?, "cached")? == 0);
    Ok(answers.len())
}

fn reader(store: &Store, p: &J, visible: &J, secret: &J) -> Result<J> {
    let count = request(store, Action::Count, p)?;
    let lookup = |id: &str| request(store, Action::Cached(id), p).map_err(|e| e.to_string());
    let public = lookup(string(&visible["id"]));
    let private = lookup(string(&secret["id"]));
    let unknown = lookup("absent");
    Ok(
        json!({"count":count,"public_exact":public.as_ref().ok()==Some(visible),
              "private_returned":private.is_ok(),"same_as_absent":private==unknown}),
    )
}

pub fn run(store: &Store, input: &J) -> Result<J> {
    ensure!(store.is_empty()?);
    let batch: Batch = serde_json::from_value(input["seed"].clone())?;
    validate(&batch)?;
    let p = &batch.policy;
    rdf::stage(store, &batch.tables, 1, p)?;
    let first = query::decide(&store.start_transaction()?, &batch.queries[0], p)?;
    let other = query::decide(&store.start_transaction()?, &batch.queries[1], p)?;
    let secret = review::private_answer(&batch, &input["hidden"])?;
    let mut tx = store.start_transaction()?;
    rdf::put(&mut tx, "cached", &first)?;
    rdf::put(&mut tx, "research", &review::research(&first))?;
    tx.commit()?;
    let before = reader(store, p, &first, &secret)?;
    let mut tx = store.start_transaction()?;
    rdf::write(&mut tx, &input["hidden"], None)?;
    rdf::put(&mut tx, "cached", &secret)?;
    tx.commit()?;
    ensure!(
        rdf::read(
            &store.start_transaction()?,
            "cached",
            &rdf::node("cached", string(&secret["id"]))
        )? == secret
    );
    let after = reader(store, p, &first, &secret)?;
    let write_denied =
        request(store, Action::Write(&secret), p).is_err_and(|e| e.to_string() == "denied");
    let mut results = vec![];
    for probe in review::writes(input, &first, &other, &secret)? {
        let table = string(&probe["table"]);
        let row = &probe["row"];
        let marker = json!({"id":"probe"});
        let mut tx = store.start_transaction()?;
        rdf::put(&mut tx, "audit", &marker)?;
        let result = rdf::put(&mut tx, table, row);
        let reason = match result {
            Ok(()) => "accepted".to_owned(),
            Err(e) => {
                let why = e.to_string();
                ensure!(
                    why.starts_with("integrity:") || why == "erased dependency",
                    "{why}"
                );
                why
            }
        };
        drop(tx);
        let check = store.start_transaction()?;
        for (name, id) in [("audit", "probe"), (table, string(&row["id"]))] {
            ensure!(rdf::quads(&check, name, &rdf::node(name, id))?.is_empty());
        }
        results.push(review::record(&probe, reason == "accepted", &reason));
    }
    let manifest = review::research(&first);
    ensure!(
        rdf::read(
            &store.start_transaction()?,
            "research",
            &rdf::node("research", string(&manifest["id"]))
        )? == manifest
    );
    Ok(
        json!({"writes":results,"before":before,"after":after,"private_write_denied":write_denied,
              "valid":first,"research":manifest}),
    )
}

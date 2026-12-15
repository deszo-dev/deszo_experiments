//! KG-07A control. Fixed population, no company names, no dynamic code.
use search_agent_lib::{
    agent_async::block_on,
    protocol::{Cell, ResultData},
    *,
};
use std::io::{read_to_string, stdin};

type ResultOf<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> ResultOf<()> {
    block_on(control())?
}

async fn control() -> ResultOf<()> {
    let input = read_to_string(stdin())?;
    let words: Vec<_> = input.split_whitespace().collect();
    let &[op, start_id, end_id] = words.as_slice() else {
        return Err("expected operation, exclusive lower ID and inclusive upper ID".into());
    };
    let ds = dataset().await?;
    let cat = catalog().await?;
    if ds.header.data_revision != cat.header.data_revision
        || ds.header.protocol_epoch != cat.header.protocol_epoch
    {
        return Err("different dataset/catalog".into());
    }
    println!(
        "PINS\t{:?}\t{:?}",
        ds.header.protocol_epoch, ds.header.data_revision
    );
    if op == "pins" {
        return Ok(());
    }
    let amount = MoneyField::new(MoneyMetric::Revenue, Year::new(2025)?);
    let mut rules = vec![
        Filter::Money {
            field: amount,
            test: Comparison::Ge(Krub::new(100_000)),
        },
        Filter::Okved {
            field: OkvedKind::Effective,
            test: CodeTest::Prefix(OkvedCode::new("25")?),
        },
    ];
    if start_id != "-" {
        rules.push(Filter::Company {
            test: Comparison::Gt(CompanyId::new(start_id.parse()?)?),
        });
    }
    if end_id != "-" {
        rules.push(Filter::Company {
            test: Comparison::Le(CompanyId::new(end_id.parse()?)?),
        });
    }
    let output = match op {
        "stats" => Output::Aggregate(Aggregate::new(
            vec![],
            vec![
                Metric::Count,
                Metric::Money {
                    field: amount,
                    aggregation: Aggregation::Sum,
                },
            ],
            vec![],
            None,
        )?),
        "keys" => Output::Rows(Rows::new(
            vec![Column::CompanyId, Column::Inn],
            vec![],
            None,
        )?),
        _ => return Err("unknown control operation".into()),
    };
    let search = Search::new(Population::AllCompanies, Filter::all(rules)?, output)?;
    let mut stream = start(
        &search,
        SearchOptions {
            expected_revision: ds.header.data_revision,
            batch_rows: BatchRows::new(8192)?,
        },
    )?;
    let result: ResultOf<()> = async {
        while let Some(page) = stream.next_page().await? {
            match page.result {
                ResultData::Aggregate { rows, .. } if op == "stats" => {
                    for row in rows {
                        match row.as_slice() {
                            [Cell::Int64(n), Cell::Decimal(value)] => {
                                println!("{n}\t{}", value.as_str())
                            }
                            [Cell::Int64(0), Cell::Null] => println!("0\t-"),
                            _ => return Err("bad control totals".into()),
                        }
                    }
                }
                ResultData::Rows { rows, .. } if op == "keys" => {
                    for row in rows {
                        match row.as_slice() {
                            [Cell::I32(id), Cell::String(inn)] => println!("{id}\t{inn}"),
                            _ => return Err("bad control key".into()),
                        }
                    }
                }
                _ => return Err("unexpected page type".into()),
            }
        }
        Ok(())
    }
    .await;
    let end = stream.close();
    result?;
    if !matches!(end?.completion, Completeness::Complete) {
        return Err("incomplete control".into());
    }
    Ok(())
}

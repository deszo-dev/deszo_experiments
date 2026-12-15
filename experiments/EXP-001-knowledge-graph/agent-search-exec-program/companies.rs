//! EXP-001 candidate discovery on a local Search AgentLib v1 publication.
use search_agent_lib::{
    agent_async::block_on,
    protocol::{Cell, ResultData},
    *,
};
use std::io::{read_to_string, stdin};

type Fallible<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn main() -> Fallible<()> {
    block_on(find())?
}

// Read to EOF even for a limited query. Close the stream on errors too.
async fn read(query: Search, options: SearchOptions) -> Fallible<Vec<ResultData>> {
    let mut stream = start(&query, options)?;
    let result: Fallible<_> = async {
        let mut pages = Vec::new();
        while let Some(page) = stream.next_page().await? {
            pages.push(page.result);
        }
        Ok(pages)
    }
    .await;
    let closed = stream.close();
    let pages = result?;
    if !matches!(closed?.completion, Completeness::Complete) {
        return Err("incomplete search".into());
    }
    Ok(pages)
}

async fn find() -> Fallible<()> {
    let input = read_to_string(stdin())?;
    let args: Vec<_> = input.split_whitespace().collect();
    let &[region, okved, year, minimum, after, through, limit] = args.as_slice() else {
        return Err("expected region, OKVED, year, min kRUB, after ID, through ID, limit".into());
    };
    let limit: u32 = limit.parse()?;
    let revenue = MoneyField::new(MoneyMetric::Revenue, Year::new(year.parse()?)?);
    let mut rules = Vec::new();
    if after != "-" {
        rules.push(Filter::Company {
            test: Comparison::Gt(CompanyId::new(after.parse()?)?),
        });
    }
    if through != "-" {
        rules.push(Filter::Company {
            test: Comparison::Le(CompanyId::new(through.parse()?)?),
        });
    }
    if region != "-" {
        rules.push(Filter::Region {
            test: SetTest::Eq(Region::new(region.parse()?)?),
        });
    }
    if okved != "-" {
        rules.push(Filter::Okved {
            field: OkvedKind::Effective,
            test: CodeTest::Prefix(OkvedCode::new(okved)?),
        });
    }
    if minimum != "-" {
        rules.push(Filter::Money {
            field: revenue,
            test: Comparison::Ge(Krub::new(minimum.parse()?)),
        });
    }
    let filter = if rules.is_empty() {
        Filter::Always
    } else {
        Filter::all(rules)?
    };
    let options = SearchOptions {
        expected_revision: dataset().await?.header.data_revision,
        batch_rows: BatchRows::new(128)?,
    };
    let output = if limit == 0 {
        Output::Count
    } else {
        let columns = vec![
            Column::CompanyId,
            Column::Inn,
            Column::Region,
            Column::Okved(OkvedKind::Effective),
            Column::Money(revenue),
            Column::Name,
        ];
        let order = Sort {
            field: Column::CompanyId,
            direction: Direction::Asc,
            nulls: NullOrder::Last,
        };
        Output::Rows(Rows::new(
            columns,
            vec![order],
            Some(RowLimit::new(limit)?),
        )?)
    };
    let query = Search::new(Population::AllCompanies, filter, output)?;
    for page in read(query, options).await? {
        match page {
            ResultData::Count(total) => println!("{total}"),
            ResultData::Rows { rows, .. } => {
                for row in rows {
                    // Quote all text, including names with commas or quotation marks.
                    let mut output = String::new();
                    for (i, cell) in row.iter().enumerate() {
                        if i > 0 {
                            output.push(',');
                        }
                        match cell {
                            Cell::Null => (),
                            Cell::I32(n) => output.push_str(&n.to_string()),
                            Cell::Decimal(n) => output.push_str(n.as_str()),
                            Cell::String(s) => {
                                output.push_str(&format!("\"{}\"", s.replace('"', "\"\"")))
                            }
                            _ => return Err("unexpected column type".into()),
                        }
                    }
                    println!("{output}");
                }
            }
            _ => return Err("unexpected result".into()),
        }
    }
    Ok(())
}

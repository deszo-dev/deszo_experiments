//! One JSON request per line (UTF-8 via pipes). No fetcher, URL resolver or JS.
use pdfium_render::prelude::*;
use scraper::{ElementRef, Html};
use serde_json::{json, Value};
use std::io::{self, BufRead};
use std::process::Command;

fn tree(el: ElementRef<'_>) -> Value {
    let a: std::collections::BTreeMap<_, _> = el.value().attrs().collect();
    let kids: Vec<_> = el
        .children()
        .filter_map(|n| {
            if let Some(t) = n.value().as_text() {
                Some(json!(t.to_string()))
            } else {
                ElementRef::wrap(n).map(tree)
            }
        })
        .collect();
    json!([el.value().name(), a, kids])
}
fn rect(r: PdfRect) -> Value {
    json!([
        r.left().value,
        r.bottom().value,
        r.right().value,
        r.top().value
    ])
}

fn pdf(engine: &Pdfium, file: &str) -> Result<Value, PdfiumError> {
    let doc = engine.load_pdf_from_file(file, None)?;
    let mut pages = Vec::new();
    for p in doc.pages().iter() {
        let text = p.text()?;
        let spans: Vec<_> = text
            .segments()
            .iter()
            .map(|s| json!([s.text(), rect(s.bounds())]))
            .collect();
        let mut links = Vec::new();
        for l in p.links().iter() {
            if let Some(a) = l.action() {
                if let Some(u) = a.as_uri_action() {
                    links.push(json!([u.uri()?, rect(l.rect()?)]));
                }
            }
        }
        pages.push(json!({"text":text.all(),"spans":spans,"links":links,
            "width":p.width().value,"height":p.height().value,"rotation":format!("{:?}",p.rotation()?)}));
    }
    Ok(json!(pages))
}
fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("read") {
        // Exercise the same offline reader as a Rust client. No shell or server.
        let code = Command::new("python")
            .args(["-B", "-S", "reader.py"])
            .args(&args[1..])
            .status()
            .expect("python")
            .code()
            .unwrap_or(1);
        std::process::exit(code)
    }
    let engine = args
        .first()
        .map(|s| Pdfium::new(Pdfium::bind_to_library(s).expect("pinned PDFium DLL")));
    for line in io::stdin().lock().lines().map_while(Result::ok) {
        let s: String = serde_json::from_str(&line).expect("JSON string");
        if let Some(e) = &engine {
            println!(
                "{}",
                pdf(e, &s).unwrap_or_else(|err| json!({"error":format!("{err:?}")}))
            );
        } else {
            let dom = Html::parse_document(&s);
            println!(
                "{}",
                json!({"html":dom.html(),"tree":tree(dom.root_element())})
            );
        }
    }
}

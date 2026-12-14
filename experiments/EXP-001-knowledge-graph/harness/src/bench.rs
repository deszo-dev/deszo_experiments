//! KG-05. One timed operation returns the complete ordered set of assessments.
//! Input and verification are outside the clock. No precomputed answer is passed to the reader.
use crate::{Batch, J, hash, json, sha, validate};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;
use std::io::{BufRead, Write, stdin, stdout};
use std::time::{Duration, Instant};

pub fn emit(row: J) -> Result<()> {
    let mut w = stdout().lock();
    serde_json::to_writer(&mut w, &row)?;
    writeln!(w)?;
    w.flush()?;
    Ok(())
}

pub fn resources() -> J {
    let read = |file: &str| std::fs::read_to_string(format!("/sys/fs/cgroup/{file}")).ok();
    let number = |file| read(file).and_then(|s| s.trim().parse::<u64>().ok());
    let cpu = read("cpu.stat").and_then(|s| {
        s.lines()
            .find_map(|l| l.strip_prefix("usage_usec ")?.parse::<u64>().ok())
    });
    json!({"peak_bytes":number("memory.peak"),"current_bytes":number("memory.current"),"cpu_us":cpu})
}

pub fn load(mut write: impl FnMut(&Batch, i32) -> Result<J>) -> Result<J> {
    let mut lines = stdin().lock().lines();
    let mut policy = J::Null;
    let disk = || -> Result<Option<u64>> {
        let Ok(dir) = std::env::var("KG_STORE") else {
            return Ok(None);
        };
        let out = std::process::Command::new("du")
            .args(["-sB1", &dir])
            .output()?;
        ensure!(out.status.success(), "du failed");
        Ok(Some(
            std::str::from_utf8(&out.stdout)?
                .split_whitespace()
                .next()
                .context("du bytes")?
                .parse()?,
        ))
    };
    let empty = disk()?;
    for k in [1, 2] {
        let line = lines.next().context("missing stage")??;
        let batch: Batch = serde_json::from_str(&line)?;
        drop(line);
        if k == 1 {
            policy = batch.policy.clone();
        }
        ensure!(batch.policy == policy && batch.queries.is_empty());
        let start = Instant::now();
        validate(&batch)?;
        let info = write(&batch, k)?;
        let us = start.elapsed().as_micros();
        emit(
            json!({"event":"write","position":k,"elapsed_us":us,"details":info,"empty_bytes":empty,"open_bytes":disk()?,
                    "assertions":batch.tables["assertions"].as_array().unwrap().len(),"usage":resources()}),
        )?;
    }
    ensure!(lines.next().is_none());
    Ok(policy)
}

pub fn measure(spec: &J, mut read: impl FnMut(&[J]) -> Result<Vec<J>>) -> Result<()> {
    let qs = spec["queries"].as_array().context("queries")?;
    ensure!(
        !qs.is_empty()
            && qs
                .iter()
                .all(|q| q["timeout_ms"].is_null() && q["projection"].is_null())
    );
    let deadline = spec["deadline_ms"].as_u64().context("deadline")?;
    ensure!((1..=600_000).contains(&deadline));
    let mut unique = BTreeMap::<String, J>::new();
    let (guard, rx) = std::sync::mpsc::channel::<Option<(Instant, usize)>>();
    // A blocked DB call cannot check its own deadline. End this isolated worker on expiry.
    let watchdog = std::thread::spawn(move || {
        while let Ok(Some((start, seq))) = rx.recv() {
            let left = Duration::from_millis(deadline).saturating_sub(start.elapsed());
            if matches!(
                rx.recv_timeout(left),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ) {
                let _ = emit(
                    json!({"event":"timeout","seq":seq,"elapsed_us":start.elapsed().as_micros()}),
                );
                std::process::exit(124);
            }
        }
    });
    for (seq, step) in spec["schedule"]
        .as_array()
        .context("schedule")?
        .iter()
        .enumerate()
    {
        let n = step["width"].as_u64().context("width")? as usize;
        let at = step["start"].as_u64().context("start")? as usize;
        ensure!(n > 0 && n <= qs.len() && at < qs.len());
        let window: Vec<_> = qs.iter().cycle().skip(at).take(n).cloned().collect();
        let start = Instant::now();
        guard.send(Some((start, seq)))?;
        let out = read(&window)?;
        let read_us = start.elapsed().as_micros();
        let bytes = serde_json::to_vec(&out)?;
        let elapsed = start.elapsed();
        guard.send(None)?;
        if elapsed > Duration::from_millis(deadline) {
            emit(json!({"event":"timeout","seq":seq,"elapsed_us":elapsed.as_micros()}))?;
            anyhow::bail!("end-to-end deadline");
        }
        ensure!(out.len() == n);
        let mut proofs = 0;
        for (a, q) in out.into_iter().zip(&window) {
            ensure!(a["requirement"] == q["id"] && a["fallback"] == false);
            proofs += a["proof"].as_array().context("missing proof")?.len();
            let mut check = a.clone();
            let id = check
                .as_object_mut()
                .unwrap()
                .remove("id")
                .context("answer id")?;
            ensure!(id == hash(&check));
            let key = q["id"].as_str().context("query id")?.to_owned();
            ensure!(
                unique.entry(key).or_insert_with(|| a.clone()) == &a,
                "unstable answer"
            );
        }
        emit(
            json!({"event":"sample","seq":seq,"elapsed_us":elapsed.as_micros(),"read_us":read_us,
                    "answers_sha256":sha(&bytes),"bytes":bytes.len(),"count":n,"proofs":proofs,"usage":resources()}),
        )?;
    }
    drop(guard);
    watchdog.join().unwrap();
    emit(json!({"event":"answers","by_id":unique}))
}

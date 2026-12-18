//! rustc -O client.rs -o .temp/scrape.exe
//! scrape.exe PYTHON SNAPSHOTS STATE < request.json
use std::{
    env,
    io::{self, Read, Write},
    process::{Command, ExitCode, Stdio},
};

fn main() -> io::Result<ExitCode> {
    let args = env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() != 3 {
        eprintln!("Usage: scrape PYTHON SNAPSHOTS STATE < request.json");
        return Ok(ExitCode::from(2));
    }
    let mut request = vec![];
    io::stdin().lock().take(65537).read_to_end(&mut request)?;
    if request.len() > 65536 {
        return Ok(ExitCode::from(2));
    }
    let mut worker = Command::new(&args[0])
        .args(["-B", "cli.py"])
        .args(&args[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    worker
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(&request)?;
    let out = worker.wait_with_output()?;
    io::stdout().write_all(&out.stdout)?;
    Ok(ExitCode::from(out.status.code().unwrap_or(1) as u8))
}

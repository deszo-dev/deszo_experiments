use reqwest::{blocking::Client, redirect, retry, Url};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Write},
    net::SocketAddr,
    time::Duration,
};

fn check(q: &Value) -> io::Result<Value> {
    let mut f = File::open(q["file"].as_str().unwrap())?;
    let mut h = Sha256::new();
    let n = io::copy(&mut f, &mut h)?;
    let sha = format!("{:x}", h.finalize());
    Ok(json!({"bytes":n,"sha256":sha,"verified":n>0 && n==q["bytes"] && sha==q["sha256"]}))
}

fn get(q: &Value) -> Result<Value, Box<dyn std::error::Error>> {
    let url = Url::parse(q["url"].as_str().unwrap())?;
    let addr = SocketAddr::new(
        q["ip"].as_str().unwrap().parse()?,
        url.port_or_known_default().unwrap(),
    );
    let timeout = Duration::from_millis(q["ms"].as_u64().unwrap());
    let cap = q["limit"].as_u64().unwrap();
    let client = Client::builder()
        .http1_only()
        .use_native_tls()
        .no_proxy()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        .redirect(redirect::Policy::none())
        .retry(retry::never())
        .resolve(url.host_str().unwrap(), addr)
        .timeout(timeout)
        .build()?;
    let mut req = client.get(url);
    for (key, val) in q["headers"].as_object().unwrap() {
        req = req.header(key, val.as_str().unwrap());
    }
    let mut res = match req.send() {
        Err(e) => return Ok(json!({"error":if e.is_timeout() {"timeout"} else {"transport"}})),
        Ok(r) => r,
    };
    let mut meta = json!({"status":res.status().as_u16(), "headers":{}});
    for k in q["allow"].as_array().unwrap() {
        let key = k.as_str().unwrap();
        if let Some(v) = res.headers().get(key) {
            meta["headers"][key] = json!(v.to_str().unwrap_or(""));
        }
    }
    let mut file = File::create_new(q["file"].as_str().unwrap())?;
    let mut h = Sha256::new();
    let mut n = 0;
    let mut buf = [0; 16384];
    loop {
        let bound = (cap + 1 - n).min(buf.len() as u64) as usize;
        match res.read(&mut buf[..bound]) {
            Ok(0) => break,
            Ok(m) => {
                n += m as u64;
                if n > cap {
                    meta["error"] = json!("limit");
                    break;
                }
                h.update(&buf[..m]);
                file.write_all(&buf[..m])?;
            }
            Err(e) => {
                meta["error"] = json!(if e.kind() == io::ErrorKind::TimedOut {
                    "timeout"
                } else {
                    "read"
                });
                break;
            }
        }
    }
    meta["read"] = json!(n);
    meta["native_sha256"] = json!(format!("{:x}", h.finalize()));
    Ok(meta)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // One authorized hop supplied by the controller. No document publication here.
    let q: Value = serde_json::from_reader(io::stdin().lock())?;
    let out = if q["mode"] == "check" {
        check(&q)?
    } else {
        get(&q)?
    };
    println!("{}", out);
    Ok(())
}

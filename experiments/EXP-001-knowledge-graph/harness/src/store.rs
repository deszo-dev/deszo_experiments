use crate::{J, hash, json, string};
use anyhow::{Result, ensure};
pub use kg_core::model::TABLES;
use kg_core::model::{Edge, Observation, Paths, Slice, roots};
use postgres::{Client, GenericClient, NoTls, Transaction};

const SCHEMA: &str = include_str!("../../adapters/postgres/schema.sql");
pub(crate) const PATHS: &str = include_str!("../../adapters/postgres/paths.sql");
pub(crate) const READ: &str = include_str!("../../adapters/postgres/observations.sql");
pub fn connect() -> Result<Client> {
    ensure!(
        std::env::var("KG_EPHEMERAL").as_deref() == Ok("D0"),
        "requires isolated D0 runner"
    );
    let mut db = Client::connect(
        "host=127.0.0.1 user=postgres dbname=postgres connect_timeout=5",
        NoTls,
    )?;
    db.batch_execute("SET search_path TO kg01; SET statement_timeout='10s'")?;
    Ok(db)
}

pub fn init(db: &mut Client) -> Result<()> {
    db.batch_execute(SCHEMA)?;
    Ok(())
}

pub fn grant_reader(db: &mut Client, policy: &J) -> Result<()> {
    ensure!(
        policy["access_scope"] == "public_fixture",
        "unknown reader scope"
    );
    db.batch_execute(include_str!("../../adapters/postgres/reader.sql"))?;
    Ok(())
}

// Only static table names from TABLES are permitted, and a repeated ID must
// designate precisely the same document, even across concurrent deliveries.
pub fn insert(tx: &mut Transaction, name: &str, rows: &J) -> Result<()> {
    ensure!(TABLES.contains(&name) || name == "research");
    let sql = format!(
        "INSERT INTO {name}(doc) SELECT value FROM jsonb_array_elements($1)
                     ON CONFLICT(id) DO NOTHING"
    );
    tx.execute(&sql, &[rows])?;
    let sql = format!(
        "SELECT count(*) FROM jsonb_array_elements($1) x
                    LEFT JOIN {name} d ON d.id=x.value->>'id' WHERE d.doc IS DISTINCT FROM x.value"
    );
    let changed: i64 = tx.query_one(&sql, &[rows])?.get(0);
    ensure!(changed == 0, "immutable key collision in {name}");
    Ok(())
}

pub fn stage(db: &mut Client, tables: &J, k: i32, publish: Option<&J>) -> Result<()> {
    let mut tx = db.transaction()?;
    for name in TABLES {
        let docs: Vec<_> = tables[name]
            .as_array()
            .unwrap()
            .iter()
            .filter(|d| d["at"].as_i64().unwrap_or(1) == k as i64)
            .collect();
        if !docs.is_empty() {
            insert(&mut tx, name, &json!(docs))?;
        }
    }
    if let Some(policy) = publish {
        seal(&mut tx, policy, k)?;
    }
    tx.commit()?;
    Ok(())
}

pub fn seal(tx: &mut Transaction, policy: &J, k: i32) -> Result<()> {
    tx.batch_execute("LOCK TABLE journal IN SHARE ROW EXCLUSIVE MODE")?;
    let previous: i32 = tx
        .query_one("SELECT coalesce(max(position),0) FROM journal", &[])?
        .get(0);
    ensure!(k == previous + 1, "non-sequential journal publication");
    let time = string(&policy["snapshots"][format!("K{k}")]);
    tx.execute(
        "INSERT INTO journal VALUES($1,$2::text::timestamptz)",
        &[&k, &time],
    )?;
    Ok(())
}

pub fn roundtrip(db: &mut impl GenericClient, tables: &J) -> Result<J> {
    let mut report = json!({});
    for name in TABLES {
        let rows: Vec<J> = db
            .query(&format!("SELECT doc FROM {name} ORDER BY id"), &[])?
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        let mut original = tables[name].as_array().unwrap().clone();
        original.sort_by(|a, b| string(&a["id"]).cmp(string(&b["id"])));
        ensure!(original == rows, "round-trip failed for {name}");
        report[name] = json!({"count":rows.len(),"sha256":hash(&json!(rows))});
    }
    Ok(report)
}

pub fn read(db: &mut impl GenericClient, q: &J, policy: &J, semantic: bool) -> Result<Slice> {
    read_paths(db, q, policy, semantic, PATHS)
}
pub(crate) fn read_paths(
    db: &mut impl GenericClient,
    q: &J,
    policy: &J,
    semantic: bool,
    paths_sql: &str,
) -> Result<Slice> {
    let id = string(&q["subject_id"]);
    let acl = string(&q["access"]);
    ensure!(q["access"] == policy["access_scope"], "unauthorized scope");
    let k = q["snapshot"].as_i64().unwrap() as i32;
    let limit = policy["max_hierarchy_edges"].as_i64().unwrap() as i32;
    ensure!(
        db.query_opt("SELECT 1 FROM journal WHERE position=$1", &[&k])?
            .is_some(),
        "snapshot unavailable"
    );
    let known = db
        .query_opt(
            "SELECT 1 FROM entities WHERE id=$1 AND doc->>'kind'='company'
              AND coalesce((doc->>'at')::integer,1)<=$2",
            &[&id, &k],
        )?
        .is_some();
    let when = q["historical"][0]
        .as_str()
        .unwrap_or_else(|| string(&q["as_of"]));
    let rows: Vec<Observation> = db
        .query(READ, &[&id, &acl, &k, &crate::proof::window(q)?.1])?
        .iter()
        .map(|r| Observation {
            assertion: r.get(0),
            obs: r.get(1),
            evidence: r.get(2),
            version: r.get(3),
            source: r.get(4),
        })
        .collect();
    let mut accessible = |name: &str| -> Result<Vec<J>> {
        Ok(db
            .query(
                &format!(
                    "SELECT doc FROM {name} WHERE subject=$1 AND doc->>'access'=$2
                          AND (doc->>'at')::integer<=$3 ORDER BY doc->>'finished' DESC,id"
                ),
                &[&id, &acl, &k],
            )?
            .iter()
            .map(|r| r.get(0))
            .collect())
    };
    let attempts = accessible("attempts")?;
    let certificates = accessible("certificates")?;
    let mut paths = Paths::default();
    let roots = roots(&rows, q, policy, semantic);
    let until = q["historical"][1].as_str();
    if !roots.is_empty() {
        paths = decode_paths(
            db.query(paths_sql, &[&acl, &k, &limit, &roots, &when, &until])?,
            &roots,
            limit,
        )?;
    }
    Ok(Slice {
        known,
        rows,
        attempts,
        certificates,
        paths,
    })
}

pub fn diagnostics(db: &mut Client) -> Result<J> {
    let plan = db
        .query_one(
            &format!("EXPLAIN (FORMAT JSON) {PATHS}"),
            &[
                &"public_fixture",
                &2i32,
                &16i32,
                &vec!["software:1c-erp"],
                &"2026-12-01T00:00:00Z",
                &None::<&str>,
            ],
        )?
        .get::<_, J>(0);
    let direct = db
        .query_one(
            &format!("EXPLAIN (FORMAT JSON) {READ}"),
            &[
                &"company:C1",
                &"public_fixture",
                &1i32,
                &(crate::timestamp(&json!("2026-12-01T00:00:00Z"))? + 1),
            ],
        )?
        .get::<_, J>(0);
    let info:J=db.query_one("SELECT jsonb_build_object('version',version(),'bytes',pg_database_size(current_database()),
        'locale',(SELECT datcollate FROM pg_database WHERE datname=current_database()),
        'config',(SELECT jsonb_object_agg(name,current_setting(name)) FROM pg_settings
         WHERE name IN ('TimeZone','shared_buffers','work_mem','maintenance_work_mem','max_connections',
         'max_parallel_workers_per_gather','max_wal_size','temp_file_limit','fsync','full_page_writes','synchronous_commit','jit','server_encoding','lc_collate')))",&[])?.get(0);
    Ok(json!({"postgres":info,"plans":{"paths":plan,"direct":direct}}))
}

pub(crate) fn decode_paths(
    rows: Vec<postgres::Row>,
    roots: &[String],
    limit: i32,
) -> Result<Paths> {
    let mut paths = Paths::default();
    for r in rows {
        let (family, src, dst): (String, String, Option<String>) = (r.get(0), r.get(1), r.get(2));
        ensure!(
            roots.binary_search(&src).is_ok(),
            "path outside requirement roots"
        );
        let Some(dst) = dst else {
            paths.incomplete.insert((family, src));
            continue;
        };
        let key = (family, src, dst);
        if r.get::<_, bool>(5) {
            paths.uncertain.insert(key);
            continue;
        }
        let ids: Vec<String> = r.get(3);
        let versions: Vec<i64> = r.get(4);
        ensure!(ids.len() == versions.len() && ids.len() <= limit as usize);
        paths.known.insert(
            key,
            ids.into_iter()
                .zip(versions)
                .map(|(id, version)| Edge { id, version })
                .collect(),
        );
    }
    Ok(paths)
}

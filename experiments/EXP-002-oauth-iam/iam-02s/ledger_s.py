"""Aggregate observations in the disposable Logto database. No raw rows leave PostgreSQL."""

import json
import re
import subprocess
from lab import BASE, LABEL, docker
from checks import require
from transport import A, B


def state(t, mode, who):
    lab = t.lab
    cid = t.ids[mode]
    account = lab.created[who]["id"]
    require(
        lab.arm == "A5"
        and lab.started
        and re.fullmatch(r"[a-zA-Z0-9_-]+", cid)
        and re.fullmatch(r"[a-zA-Z0-9_-]+", account),
        "local_only",
    )
    db = lab.containers["db"]["id"]
    require(
        db in lab.owned["container"]
        and docker(
            "inspect", "--format", '{{index .Config.Labels "' + LABEL + '"}}', db
        )
        == lab.run_id,
        "ownership",
    )
    sql = f"""
    BEGIN READ ONLY;
    SET LOCAL statement_timeout='4s';
    WITH data AS (
       SELECT model_name, id, payload, payload_grant_id, consumed_at,
              round(extract(epoch from (expires_at-now())))::int AS remaining
        FROM oidc_model_instances
        WHERE payload_account_id='{account}' AND expires_at>now()
          AND (payload->>'clientId'='{cid}' OR
               (model_name='Session' AND payload->'authorizations' ? '{cid}'))
    ), grants AS (SELECT * FROM data WHERE model_name='Grant'),
    rt AS (SELECT * FROM data WHERE model_name='RefreshToken'),
    s AS (SELECT * FROM data WHERE model_name='Session')
    SELECT json_build_object(
      'grants',(SELECT count(*) FROM grants),
      'a',(SELECT count(*) FROM grants WHERE payload->'resources' ? '{A}'),
      'b',(SELECT count(*) FROM grants WHERE payload->'resources' ? '{B}'),
      'both',(SELECT count(*) FROM grants WHERE payload->'resources' ? '{A}' AND payload->'resources' ? '{B}'),
      'other',(SELECT count(*) FROM grants WHERE ((payload->'resources') - '{A}'::text - '{B}'::text)<>'{{}}'::jsonb),
      'sessions',(SELECT count(*) FROM s),
      'unused_rows',(SELECT count(*) FROM rt WHERE consumed_at IS NULL),
      'consumed_rows',(SELECT count(*) FROM rt WHERE consumed_at IS NOT NULL),
      'distinct_rt_grants',(SELECT count(distinct payload_grant_id) FROM rt),
      'rt_with_grant',(SELECT count(*) FROM rt JOIN grants ON rt.payload_grant_id=grants.id),
      'unconsumed_a',(SELECT count(*) FROM rt WHERE consumed_at IS NULL AND (payload->'resource') ? '{A}'),
      'unconsumed_b',(SELECT count(*) FROM rt WHERE consumed_at IS NULL AND (payload->'resource') ? '{B}'),
      'remaining_rt_s',(SELECT max(remaining) FROM rt WHERE consumed_at IS NULL),
      'remaining_grant_s',(SELECT max(remaining) FROM grants),
      'remaining_session_s',(SELECT max(remaining) FROM s)
    );
    ROLLBACK;
    """
    r = subprocess.run(
        [
            *BASE,
            "exec",
            "-i",
            db,
            "psql",
            "-XqAt",
            "-v",
            "ON_ERROR_STOP=1",
            "-U",
            "lab",
            "-d",
            "lab",
        ],
        input=sql,
        capture_output=True,
        text=True,
        timeout=35,
    )
    require(r.returncode == 0, "aggregate_unavailable")
    data = json.loads(r.stdout)
    require(all(v is None or type(v) is int for v in data.values()), "aggregate_only")
    return data

"""O16. Read-only expiry deltas from the isolated D0 database, never credential values."""

import re
import json
import subprocess
from checks import require
from lab import BASE, LABEL, docker


def window(t):
    lab = t.lab
    db = lab.containers["db"]["id"]
    user, client = lab.created["u1"]["id"], t.ids["chat"]
    require(
        lab.arm == "A5"
        and lab.started
        and db in lab.owned["container"]
        and all(re.fullmatch(r"[a-zA-Z0-9_-]+", v) for v in (user, client)),
        "local_measurement",
    )
    require(
        docker("inspect", "--format", '{{index .Config.Labels "' + LABEL + '"}}', db)
        == lab.run_id,
        "ownership",
    )
    sql = f"""
    BEGIN READ ONLY;
    SET LOCAL statement_timeout='4s';
    WITH samples AS (
      SELECT model_name, extract(epoch from expires_at) AS deadline,
        (payload->>'iat')::numeric AS issued, consumed_at IS NULL AS fresh, payload_grant_id
      FROM oidc_model_instances
      WHERE payload_account_id='{user}' AND expires_at>now() AND (
        (model_name='RefreshToken' AND payload->>'clientId'='{client}') OR
        (model_name='Session' AND payload->'authorizations' ? '{client}'))
    ), rt AS (SELECT * FROM samples WHERE model_name='RefreshToken')
    SELECT json_build_object(
        'rt_rows',count(*), 'active_rows',count(*) filter (where fresh),
        'grant_count',count(distinct payload_grant_id),
        'dated_rows',count(issued),
        'first_ttl_s',round(min(deadline)-min(issued)),
        'expiry_shift_s',round(max(deadline) filter (where fresh)-min(deadline)),
        'span_s',round(max(deadline) filter (where fresh)-min(issued)),
        'session_s',(SELECT round(max(deadline-issued)) FROM samples WHERE model_name='Session')
    ) FROM rt;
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
    require(r.returncode == 0, "database_read")
    metrics = json.loads(r.stdout)
    require(
        all(v is None or type(v) is int for v in metrics.values()),
        "redacted_aggregates",
    )
    return metrics

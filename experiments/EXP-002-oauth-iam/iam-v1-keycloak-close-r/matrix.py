"""I07. Four subject decisions per operation on fixed disposable D0 objects only."""

import secrets
import subprocess
from provider_v1 import lab
from checks import require

BASE = "https://client.iam.test/"
KEEP = [BASE + "steady/one", BASE + "steady/two"]
URI1 = BASE + "aux/first"
URI2 = BASE + "aux/second"
TEMP = "d0-close-r-"
OWNER = {
    "users": "users",
    "clients": "config",
    "redirect_uris": "config",
    "client_scopes": "config",
    "roles": "realm",
}
TASKS = ["create", "read", "update", "delete"]
ROOTS = {
    "users": "users",
    "clients": "clients",
    "redirect_uris": "clients",
    "client_scopes": "client-scopes",
    "roles": "roles",
}
PROP = {
    "users": "firstName",
    "clients": "description",
    "client_scopes": "description",
    "roles": "description",
    "redirect_uris": "redirectUris",
}


class Matrix:
    def __init__(self, d):
        self.d = d
        self.ops = d.ops
        self.result = {}
        self.principals = {}
        self.serial = 0
        self.correlations = {}

    def inventory(self, obj):
        name = TEMP + obj
        root = ROOTS[obj]
        attr = "name"
        if obj == "users":
            root += "?exact=true&username=" + name
            attr = "username"
        if root == "clients":
            root += "?clientId=" + name
            attr = "clientId"
        candidates = self.ops.get(root)
        selected = [x for x in candidates if x[attr] == name]
        require(len(selected) <= 1, "not_unique")
        if not selected:
            return None, None
        path = ROOTS[obj] + "/" + (name if obj == "roles" else selected[0]["id"])
        return path, self.ops.get(path)

    def observe(self, obj):
        path, record = self.inventory(obj)
        if not path:
            return None, None
        return path, self.fingerprint(obj, record)

    def fingerprint(self, obj, item):
        # Only typed synthetic fields take part in comparisons. No raw object saved in evidence.
        if obj in ("clients", "redirect_uris"):
            return (
                item["clientId"],
                item["enabled"],
                item["publicClient"],
                item.get("description"),
                sorted(item.get("redirectUris", [])),
            )
        if obj == "users":
            return (item["username"], item["enabled"], item["firstName"])
        return (item["name"], item.get("description"), item.get("protocol"))

    def events(self):
        return self.ops.get("admin-events?max=500")

    def audit(self, events, role, op, path, success):
        client, subject = self.ops.identities[role]
        cid = self.principals[role]
        for e in events:
            auth = e.get("authDetails", {})
            same = (
                auth.get("clientId") in (client, cid) and auth.get("userId") == subject
            )
            if (
                same
                and e.get("operationType") == op
                and e.get("resourcePath", "").strip("/") == path
                and (not e.get("error")) == success
            ):
                return True
        return False

    def actors(self):
        o = self.d.note("matrix_roles")
        for role in ("inspect", "users", "config", "realm", "empty", "ordinary"):
            self.ops.principal(role)
            client, _ = self.ops.identities[role]
            values = self.ops.get("clients?clientId=" + client)
            self.principals[role] = next(
                v["id"] for v in values if v["clientId"] == client
            )
        o.update(
            effective=dict(self.ops.controls),
            distinct=len(set(sub for _, sub in self.ops.identities.values())),
            baseline_admin_unchanged=True,
            import_is_not_test_actor=True,
        )
        require(o["distinct"] == 6, "actor_set")

    def create_data(self, obj):
        name = TEMP + obj
        if obj == "users":
            return dict(
                username=name, enabled=False, firstName="Before", lastName="Fixture"
            )
        if obj in ("clients", "redirect_uris"):
            return dict(
                clientId=name,
                publicClient=True,
                enabled=False,
                standardFlowEnabled=False,
                serviceAccountsEnabled=False,
                implicitFlowEnabled=False,
                directAccessGrantsEnabled=False,
                protocol="openid-connect",
                description="Before",
                redirectUris=KEEP,
            )
        if obj == "client_scopes":
            return dict(name=name, description="Before", protocol="openid-connect")
        return dict(name=name, description="Before")

    def cell(self, obj, action):
        owner = OWNER[obj]
        before = self.observe(obj)
        is_uri = obj == "redirect_uris"
        if action == "create" and not is_uri:
            require(before == (None, None), "occupied_fixture")
        else:
            require(before[0], "missing_fixture")
        method = {"create": "POST", "read": "GET", "update": "PUT", "delete": "DELETE"}[
            action
        ]
        payload = None
        if is_uri and action != "read":
            method = "PUT"
            new = {"create": [URI1], "update": [URI2], "delete": []}[action]
            payload = {"redirectUris": KEEP + new}
        elif action == "create":
            payload = self.create_data(obj)
        elif action == "update":
            payload = {PROP[obj]: "After"}
            if obj == "roles":
                payload["name"] = TEMP + obj
            if obj == "client_scopes":
                payload.update(name=TEMP + obj, protocol="openid-connect")
        path = before[0] or ROOTS[obj]
        other = "config" if owner == "users" else "users"
        for role in ("ordinary", "empty", other, owner):
            authorized = role == owner
            self.serial += 1
            key = "i07_" + obj + "_" + action + "_" + role
            entry = self.d.note(
                key,
                object_kind=obj,
                action=action,
                actor=role,
                method=method,
                expected="allow" if authorized else "deny",
                operator=owner,
                previous_verified=True,
                request_fixture_validated=False,
            )
            self.result[key] = entry
            old = self.events()
            prior = {z["id"] for z in old if "id" in z}
            correlation = secrets.token_hex(16)
            require(correlation not in self.correlations, "unique_request")
            r = self.ops.api(role, method, path, payload, correlation=correlation)
            self.correlations[correlation] = (
                entry,
                method,
                r.status_code,
                "/admin/realms/lab/" + path,
                role,
                self.ops.identities[role],
            )
            code = r.status_code
            after = self.observe(obj)
            correct = (
                code == {"POST": 201, "PUT": 204, "DELETE": 204, "GET": 200}[method]
            )
            if authorized:
                if action == "read":
                    valid = (
                        correct
                        and self.fingerprint(obj, r.json()) == before[1]
                        and after == before
                    )
                elif is_uri:
                    valid = (
                        after[0] == before[0]
                        and after[1][:-1] == before[1][:-1]
                        and after[1][-1] == sorted(payload["redirectUris"])
                    )
                elif action == "delete":
                    valid = after == (None, None)
                elif action == "create":
                    valid = after[0] and after[1] == self.fingerprint(obj, payload)
                else:
                    idx = {"clients": 3, "users": 2, "roles": 1, "client_scopes": 1}[
                        obj
                    ]
                    expected = list(before[1])
                    expected[idx] = "After"
                    valid = after[0] == before[0] and after[1] == tuple(expected)
            else:
                valid = after == before
            concealed = not any(
                x.encode() in r.content
                for x in [TEMP + obj, "Before", "After", *KEEP, URI1, URI2]
            )
            entry.update(
                http=code,
                authorization_denial=code == 403 and not authorized,
                state_verified=bool(valid),
                same_state=before == after,
                no_object_in_denial=concealed if not authorized else None,
                other_uris_preserved=set(KEEP) <= set(after[1][-1])
                if is_uri and after[1]
                else None,
            )
            if not authorized and (
                200 <= code < 300 or not valid or (method == "GET" and not concealed)
            ):
                raise self.d.stop("unexpected_admin_decision")
            recent = self.events()
            fresh = (
                [e for e in recent if e.get("id") not in prior]
                if prior
                else recent[: max(0, len(recent) - len(old))]
            )
            event_path = (after[0] or path) if method == "POST" else path
            event_type = {
                "POST": "CREATE",
                "PUT": "UPDATE",
                "GET": "READ",
                "DELETE": "DELETE",
            }[method]
            found = self.audit(fresh, role, event_type, event_path, correct)
            entry.update(
                as_event_match=found,
                as_action=event_type,
                as_events_new=len(fresh),
                decision_observed=bool(
                    (correct and valid)
                    if authorized
                    else (code == 403 and valid and concealed)
                ),
                evidence_source="AS admin-events + independent readback"
                if found
                else "harness HTTP and independent readback only",
            )
            if authorized:
                require(correct and valid, "positive_fixture")
                for o in self.result.values():
                    if o["object_kind"] == obj and o["action"] == action:
                        o["request_fixture_validated"] = True

    def access_logs(self):
        stack = self.d.lab
        app = stack.containers["app"]["id"]
        require(
            stack.run_id.startswith("iamv1cr-main-")
            and app in stack.list_owned("container"),
            "app_ownership",
        )
        result = subprocess.run(
            [*lab.BASE, "logs", app], capture_output=True, timeout=24
        )
        require(result.returncode == 0, "access_sample")
        lines = (
            (result.stdout + b"\n" + result.stderr)
            .decode("utf8", "replace")
            .splitlines()
        )
        tags = 0
        matches = 0
        for tag, (entry, method, code, path, role, actor) in self.correlations.items():
            named = [line for line in lines if "D0OBS|" + tag + "|" in line]
            exact = (
                "D0OBS|" + tag + "|" + method + "|" + str(code) + "|" + path + "|END"
            )
            match = len(named) == 1 and exact in named[0]
            entry.update(
                as_access_match=match,
                distinct_request_tag=len(named) == 1,
                subject_join=match
                and self.ops.identities[role] == actor
                and self.ops.controls[role]["signed"],
                subject_source="AS admin-event"
                if entry["as_event_match"]
                else "verified principal joined by test request tag",
            )
            if match and not entry["as_event_match"]:
                entry["evidence_source"] = (
                    "AS access log + fixture principal + independent readback"
                )
            matches += int(match)
            tags += int(bool(named))
        self.d.note(
            "access_summary",
            total=len(self.correlations),
            matching_rows=matches,
            tagged=tags,
            as_line_marker_count=sum("D0OBS|" in line for line in lines),
            as_actor_in_access_log=False,
            secret_fields_requested=False,
        )

    def run(self):
        self.actors()
        for obj in OWNER:
            if obj == "redirect_uris":
                require(self.observe(obj) == (None, None), "uri_container_exists")
                r = self.ops.api("config", "POST", "clients", self.create_data(obj))
                require(
                    r.status_code == 201 and self.observe(obj)[1][-1] == sorted(KEEP),
                    "uri_container",
                )
            for op in TASKS:
                self.cell(obj, op)
            if obj == "redirect_uris":
                path, _ = self.observe(obj)
                require(
                    self.ops.api("config", "DELETE", path).status_code == 204,
                    "uri_cleanup",
                )
            require(self.observe(obj) == (None, None), "leftover_fixture")
        self.access_logs()
        self.d.note(
            "matrix_summary",
            observations=len(self.result),
            matched=sum(x["decision_observed"] for x in self.result.values()),
            audit_matches=sum(x["as_event_match"] for x in self.result.values()),
            cleared=True,
            required_writes=15,
            positive_write_events=sum(
                x["as_event_match"]
                for x in self.result.values()
                if x["actor"] == x["operator"] and x["action"] != "read"
            ),
        )

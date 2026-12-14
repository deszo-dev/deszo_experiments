"""Single-request Streamable HTTP over loopback TLS. No AS, session store or custom token issuance."""

import json
import ssl
import threading
import time
from urllib.parse import urlsplit
import requests
import jwt
from checks import Callback, Endpoint, require
from lab import D0, RS

A = RS
B = D0["resources"][1]["uri"]
CLIENT = "https://client.iam.test"
CB = CLIENT + "/cb"
DOCUMENT = CLIENT + "/client.json"
PRM = "/.well-known/oauth-protected-resource/mcp"
READ = "research:read"
EXEC = "research:execute"
ADMIN = "research:admin"
VERSION = "2026-07-28"
NS = "io.modelcontextprotocol/"
INFO = {"name": "deszo-lab", "version": "0.1.2"}
TOOLS = {"research_list": READ, "research_execute": EXEC}
META = {
    "client_id": DOCUMENT,
    "client_name": "DESZO Laboratory",
    "redirect_uris": [CB],
    "grant_types": ["authorization_code", "refresh_token"],
    "response_types": ["code"],
    "token_endpoint_auth_method": "none",
    "token_endpoint_auth_methods_supported": ["none"],
    "scope": "openid research:read",
}
RESOURCE = {r["uri"]: r for r in D0["resources"]}
ACTORS = {u["id"]: u for u in D0["users"]}
OBJECTS = {o["id"]: o for o in D0["objects"]}


def scope_set(claims):
    scopes = claims.get("scope", [])
    return set(scopes.split() if isinstance(scopes, str) else scopes)


class Cache:
    """No stale fallback and no outbound requests on an unrecognized key ID."""

    def __init__(self, fetch, ttl=30, clock=time.monotonic):
        self.fetch = fetch
        self.clock = clock
        self.ttl = ttl
        self.until = 0
        self.keys = []
        self.lock = threading.Lock()

    def select(self, kid, alg):
        with self.lock:
            if self.clock() >= self.until:
                self.keys = []
                self.keys = self.fetch()
                self.until = self.clock() + self.ttl
            candidates = [
                k
                for k in self.keys
                if k.get("kid") == kid
                and k.get("alg", alg) == alg
                and k.get("use", "sig") == "sig"
            ]
            if not kid or len(candidates) != 1:
                raise jwt.InvalidTokenError("key")
            return candidates[0]


class Validator:
    algorithms = ("RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA")

    def __init__(self, issuer, keys):
        self.issuer = issuer
        self.keys = keys

    def check(self, raw, uri):
        header = jwt.get_unverified_header(raw)
        alg = header["alg"]
        if alg not in self.algorithms:
            raise jwt.InvalidTokenError("alg")
        key = jwt.PyJWK.from_dict(
            self.keys.select(header.get("kid"), alg), algorithm=alg
        )
        c = jwt.decode(
            raw,
            key.key,
            algorithms=[alg],
            issuer=self.issuer,
            audience=uri,
            options={"require": ["iss", "sub", "iat", "exp", "aud"]},
        )
        if (
            header.get("typ", "JWT").lower()
            not in ("jwt", "at+jwt", "application/at+jwt")
            or not c["sub"]
        ):
            raise jwt.InvalidTokenError("type")
        aud = c["aud"] if isinstance(c["aud"], list) else [c["aud"]]
        if set(aud).intersection(RESOURCE) != {uri}:
            raise jwt.InvalidTokenError("resource isolation")
        return c


class Bindings:
    def __init__(self):
        self.users = {}
        self.ambiguous = set()

    def bind(self, claims, user):
        if user not in ACTORS:
            raise ValueError("missing user")
        key = (claims["iss"], claims["sub"])
        if self.users.get(key, user) != user:
            self.ambiguous.add(key)
        if key in self.ambiguous:
            raise ValueError("identity_collision")
        self.users[key] = user

    def lookup(self, c):
        key = (c["iss"], c["sub"])
        return None if key in self.ambiguous else self.users.get(key)


def permitted(user, uri, obj, scopes):
    who = ACTORS.get(user)
    item = OBJECTS.get(obj)
    return bool(
        who
        and item
        and item["resource"] == RESOURCE[uri]["id"]
        and item["tenant"] == who["tenant"]
        and (item["owner"] == user or (who["role"] == "admin" and ADMIN in scopes))
    )


def tools():
    return [
        {
            "name": n,
            "description": "Read one synthetic object"
            if n == "research_list"
            else "Run a synthetic no-cost operation",
            "inputSchema": {
                "type": "object",
                "properties": {"object": {"type": "string"}},
                "required": ["object"],
                "additionalProperties": False,
            },
            "annotations": {
                "readOnlyHint": n == "research_list",
                "destructiveHint": False,
                "openWorldHint": False,
            },
            "_meta": {"securitySchemes": [{"type": "oauth2", "scopes": [scope]}]},
        }
        for n, scope in TOOLS.items()
    ]


def challenge(uri, err=None, scope=READ):
    msg = (
        'Bearer resource_metadata="'
        + uri.split("/mcp")[0]
        + PRM
        + '", scope="'
        + scope
        + '"'
    )
    return msg + (', error="' + err + '"' if err else "")


class Handler(Callback):
    def reply(self, code, body=None, auth=None):
        data = (
            json.dumps(body, separators=(",", ":")).encode()
            if body is not None
            else b""
        )
        self.send_response(code)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        if auth:
            self.send_header("WWW-Authenticate", auth)
        if code == 405:
            self.send_header("Allow", "POST")
        self.end_headers()
        self.wfile.write(data)

    def origin(self):
        if self.headers.get("Origin") not in (None, CLIENT):
            return None
        host = self.headers.get("Host", "").lower()
        return {urlsplit(x).hostname: x for x in (A, B, CLIENT)}.get(host)

    def do_GET(self):
        uri = self.origin()
        if not uri:
            return self.reply(403)
        path = urlsplit(self.path).path
        if uri == CLIENT:
            if self.path == "/client.json":
                return self.reply(200, META)
            if path in ("/start", "/done", "/cb") and getattr(
                self.server, "target", None
            ):
                return super().do_GET()
            return self.reply(404)
        if self.path == PRM:
            return self.reply(
                200,
                dict(
                    resource=uri,
                    authorization_servers=[self.server.issuer],
                    bearer_methods_supported=["header"],
                    scopes_supported=RESOURCE[uri]["scopes"],
                ),
            )
        if self.path == "/mcp":
            return self.reply(405)
        return self.reply(404)

    def do_POST(self):
        uri = self.origin()
        if uri not in RESOURCE:
            return self.reply(403)
        if self.path != "/mcp":
            return self.reply(404)
        if self.headers.get_content_type() != "application/json":
            return self.reply(415)
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 65536:
                raise ValueError
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError
            idx = data["id"]
            method = data["method"]
            p = data["params"]
            meta = p["_meta"]
            if (
                data.get("jsonrpc") != "2.0"
                or not isinstance(idx, (int, str))
                or method != self.headers.get("Mcp-Method")
                or self.headers.get("MCP-Protocol-Version") != VERSION
                or meta.get(NS + "protocolVersion") != VERSION
                or not isinstance(meta.get(NS + "clientCapabilities"), dict)
                or (
                    method == "tools/call"
                    and p.get("name") != self.headers.get("Mcp-Name")
                )
            ):
                raise ValueError
        except (KeyError, AttributeError, TypeError, ValueError):
            return self.reply(
                400,
                {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32602, "message": "Invalid request metadata"},
                },
            )
        auth = self.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return self.reply(401, auth=challenge(uri))
        try:
            c = self.server.validator[uri].check(auth[7:], uri)
            roles = scope_set(c)
            who = self.server.bindings.lookup(c)
        except (
            ValueError,
            KeyError,
            TypeError,
            requests.RequestException,
            jwt.PyJWTError,
            RuntimeError,
        ):
            return self.reply(401, auth=challenge(uri, "invalid_token"))
        if who is None:
            return self.reply(403)
        info = {**INFO, "name": RESOURCE[uri]["id"]}
        if method == "server/discover":
            output = {
                "capabilities": {"tools": {}},
                "supportedVersions": [VERSION],
            }
        elif method == "tools/list":
            output = {"tools": tools()}
        elif method == "tools/call":
            name = p.get("name")
            args = p.get("arguments")
            if (
                name not in TOOLS
                or not isinstance(args, dict)
                or set(args) != {"object"}
                or not isinstance(args["object"], str)
            ):
                return self.reply(
                    400,
                    {
                        "jsonrpc": "2.0",
                        "id": idx,
                        "error": {
                            "code": -32602,
                            "message": "Invalid tool or arguments",
                        },
                    },
                )
            target = TOOLS[name]
            if target not in roles:
                ch = challenge(uri, "insufficient_scope", target)
                error = {
                    "isError": True,
                    "content": [{"type": "text", "text": "Insufficient scope"}],
                    "_meta": {"mcp/www_authenticate": [ch]},
                }
                return self.reply(403, dict(jsonrpc="2.0", id=idx, result=error), ch)
            if not permitted(who, uri, args["object"], roles):
                return self.reply(
                    403,
                    dict(
                        jsonrpc="2.0",
                        id=idx,
                        error={"code": -32003, "message": "Access denied"},
                    ),
                )
            if target == EXEC:
                self.server.executions += 1
            output = {
                "isError": False,
                "content": [
                    {
                        "type": "text",
                        "text": args["object"]
                        if target == READ
                        else "synthetic-execution-ok",
                    }
                ],
            }
        elif method == "ping":
            output = {}
        else:
            return self.reply(
                404,
                dict(
                    jsonrpc="2.0",
                    id=idx,
                    error={"code": -32601, "message": "Method not found"},
                ),
            )
        output["_meta"] = {NS + "serverInfo": info}
        return self.reply(200, dict(jsonrpc="2.0", id=idx, result=output))


def serve(suite):
    srv = Endpoint(("127.0.0.1", 443), Handler)
    suite.servers[443] = srv
    srv.issuer = suite.lab.issuer
    srv.bindings = Bindings()
    srv.executions = 0

    def fetch():
        r = suite.lab.call("GET", suite.md["jwks_uri"])
        r.raise_for_status()
        return r.json()["keys"]

    srv.validator = {uri: Validator(srv.issuer, Cache(fetch)) for uri in RESOURCE}
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(suite.lab.path / "leaf.pem", suite.lab.path / "leaf.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class Client:
    def __init__(self, lab):
        self.lab = lab
        self.tx = 0
        self.http = requests.Session()
        self.http.trust_env = False
        self.http.verify = lab.ca

    def get(self, url):
        require(
            url in [u.split("/mcp")[0] + PRM for u in RESOURCE] + [DOCUMENT],
            "not_local",
        )
        return self.http.get(url, allow_redirects=False, timeout=5)

    def call(
        self, uri, token=None, method="tools/list", tool=None, obj=None, origin=CLIENT
    ):
        require(uri in RESOURCE, "not_local")
        self.tx += 1
        params = {
            "_meta": {
                NS + "protocolVersion": VERSION,
                NS + "clientInfo": INFO,
                NS + "clientCapabilities": {},
            }
        }
        headers = {
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": VERSION,
            "Mcp-Method": method,
            "Origin": origin,
        }
        if token:
            headers["Authorization"] = "Bearer " + token
        if tool:
            headers["Mcp-Name"] = tool
            params.update(name=tool, arguments={"object": obj})
        body = dict(jsonrpc="2.0", id=self.tx, method=method, params=params)
        r = self.http.post(
            uri, json=body, headers=headers, allow_redirects=False, timeout=7
        )
        if r.status_code == 200:
            d = r.json()
            require(
                d["id"] == self.tx and d["jsonrpc"] == "2.0" and "result" in d,
                "invalid_json_rpc",
            )
        return r

    def tool(self, uri, token, obj="a1", execute=False):
        return self.call(
            uri,
            token,
            "tools/call",
            "research_execute" if execute else "research_list",
            obj,
        )

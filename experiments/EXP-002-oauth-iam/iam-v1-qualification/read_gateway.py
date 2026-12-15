"""TLS D0 read-only transport. No downstream service, plugin dispatch or mutation route."""

import json
import ssl
import threading
import time
from urllib.parse import urlsplit

import jwt
from accounts import Identity
from checks import Callback, Endpoint
from transport import (
    A,
    B,
    CLIENT,
    PRM,
    Handler,
    VERSION,
    NS,
    READ,
    Cache,
    challenge,
)

TOOL = {
    "name": "research_list",
    "description": "Read one existing D0 object",
    "inputSchema": {
        "type": "object",
        "properties": {"object": {"type": "string"}},
        "required": ["object"],
        "additionalProperties": False,
    },
    "annotations": {
        "readOnlyHint": True,
        "destructiveHint": False,
        "openWorldHint": False,
    },
    "_meta": {"securitySchemes": [{"type": "oauth2", "scopes": [READ]}]},
}


class Verify:
    algorithms = ("RS256",)

    def __init__(self, session, cfg):
        self.allowed = {
            x["id"]: cfg["resources"][x["target"]] for x in cfg["clients"].values()
        }

        def fetch():
            r = session.lab.call("GET", session.md["jwks_uri"])
            r.raise_for_status()
            return r.json()["keys"]

        self.issuer = session.lab.issuer
        self.keys = Cache(fetch, ttl=30)

    def signing_key(self, raw):
        header = jwt.get_unverified_header(raw)
        if header.get("alg") != "RS256" or header.get("typ", "").lower() not in (
            "jwt",
            "at+jwt",
            "application/at+jwt",
        ):
            raise jwt.InvalidTokenError("header")
        jwk = self.keys.select(header.get("kid"), "RS256")
        return jwt.PyJWK.from_dict(jwk, algorithm="RS256").key

    def audit_audience(self, raw, cfg, expected):
        """Only classify an already rejected signed token. Never return a principal."""
        labels = {uri: key + "_url" for key, uri in cfg["resources"].items()}
        labels.update({k: k + "_id" for k in cfg["resources"]})
        labels.update(
            {v["id"]: alias + "_client" for alias, v in cfg["clients"].items()}
        )
        c = jwt.decode(
            raw,
            self.signing_key(raw),
            algorithms=list(self.algorithms),
            issuer=self.issuer,
            audience=list(labels),
            options={"require": ["iat", "exp", "iss", "sub", "azp", "typ", "aud"]},
        )
        aud = c["aud"] if isinstance(c["aud"], list) else [c["aud"]]
        return dict(
            signed=True,
            target_exact=aud == [expected],
            audience_labels=[labels.get(a, "other") for a in aud],
            bearer=c["typ"] == "Bearer",
            at_s=c["exp"] - c["iat"],
        )

    def identity(self, raw, uri):
        if uri not in self.allowed.values():
            raise jwt.InvalidAudienceError("unregistered resource")
        c = jwt.decode(
            raw,
            self.signing_key(raw),
            algorithms=list(self.algorithms),
            issuer=self.issuer,
            audience=uri,
            options={"require": ["iat", "exp", "iss", "sub", "azp", "typ", "aud"]},
        )
        aud = c["aud"] if isinstance(c["aud"], list) else [c["aud"]]
        cid = c.get("azp")
        scopes = set(c.get("scope", "").split())
        if (
            c.get("typ") != "Bearer"
            or not c["sub"]
            or c.get("token_use") not in (None, "access")
            or any(k in c for k in ("at_hash", "c_hash"))
            or self.allowed.get(cid) != uri
            or aud != [uri]
            or not 0 < c["exp"] - c["iat"] <= 300
            or c.get("client_id", cid) != cid
            or any(s.startswith("research:") and s != READ for s in scopes)
        ):
            raise jwt.InvalidTokenError("purpose or boundary")
        return Identity(c["iss"], c["sub"], cid, c["iat"], c["exp"], READ in scopes)


class ReadHandler(Handler):
    def do_GET(self):
        uri = self.origin()
        if uri in (CLIENT, B) and urlsplit(self.path).path in (
            "/start",
            "/cb",
            "/done",
        ):
            if (
                getattr(self.server, "target", None)
                and urlsplit(self.server.target.redirect).hostname
                == urlsplit(uri).hostname
            ):
                return Callback.do_GET(self)
        if uri == A and self.path == PRM:
            return self.reply(
                200,
                dict(
                    resource=A,
                    authorization_servers=[self.server.issuer],
                    bearer_methods_supported=["header"],
                    scopes_supported=[READ],
                ),
            )
        return self.reply(405 if uri in (A, B) and self.path == "/mcp" else 404)

    def do_POST(self):
        uri = self.origin()
        if uri not in (A, B) or self.path != "/mcp":
            return self.reply(404)
        raw = self.headers.get("Authorization", "")
        if not raw.startswith("Bearer "):
            return self.reply(401, auth=challenge(uri))
        try:
            person = self.server.verify.identity(raw[7:], uri)
        except Exception:
            return self.reply(401, auth=challenge(uri, "invalid_token"))
        try:
            n = int(self.headers["Content-Length"])
            if (
                not 0 < n <= 65536
                or self.headers.get_content_type() != "application/json"
            ):
                return self.reply(400)
            msg = json.loads(self.rfile.read(n))
            op, params, idx = msg["method"], msg["params"], msg["id"]
            meta = params["_meta"]
            if (
                msg["jsonrpc"] != "2.0"
                or self.headers.get("Mcp-Method") != op
                or self.headers.get("Mcp-Protocol-Version") != VERSION
                or meta[NS + "protocolVersion"] != VERSION
                or not isinstance(meta[NS + "clientCapabilities"], dict)
            ):
                return self.reply(400)
        except (ValueError, KeyError, TypeError):
            return self.reply(400)
        item = None
        if op == "tools/call":
            args = params.get("arguments")
            if (
                params.get("name") != TOOL["name"]
                or self.headers.get("Mcp-Name") != TOOL["name"]
            ):
                return self.reply(
                    403,
                    {
                        "jsonrpc": "2.0",
                        "id": idx,
                        "error": {"code": -32601, "message": "Tool unavailable"},
                    },
                )
            if (
                not isinstance(args, dict)
                or set(args) != {"object"}
                or not isinstance(args["object"], str)
            ):
                return self.reply(400)
            item = args["object"]
        if not self.server.accounts.permits(
            person, item, "rs-a" if uri == A else "rs-b", int(time.time())
        ):
            return self.reply(
                403,
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "error": {"code": -32003, "message": "Access denied"},
                },
            )
        out = {
            "resultType": "complete",
            "_meta": {NS + "serverInfo": {"name": "deszo-d0", "version": "0.2.0"}},
        }
        if op == "server/discover":
            out.update(
                capabilities={"tools": {}},
                supportedVersions=[VERSION],
                ttlMs=0,
                cacheScope="private",
            )
        elif op == "tools/list":
            out.update(tools=[TOOL], ttlMs=0, cacheScope="private")
        elif op == "tools/call":
            self.server.reads += 1
            out.update(isError=False, content=[{"type": "text", "text": item}])
        else:
            return self.reply(404)
        return self.reply(200, dict(jsonrpc="2.0", id=idx, result=out))


def serve(session, cfg, accounts):
    srv = Endpoint(("127.0.0.1", 443), ReadHandler)
    srv.issuer = session.lab.issuer
    srv.accounts = accounts
    srv.verify = Verify(session, cfg)
    srv.reads = 0
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(session.lab.path / "leaf.pem", session.lab.path / "leaf.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    session.servers[443] = srv
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv

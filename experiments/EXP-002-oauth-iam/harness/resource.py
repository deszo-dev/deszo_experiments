"""Synthetic RS-A only. No MCP transport or token minting."""

import ssl
import threading
from http.server import BaseHTTPRequestHandler
from urllib.parse import urlsplit

import jwt
from lab import D0, RS


class Resource(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        s = self.server.suite
        path = urlsplit(self.path)
        auth = self.headers.get("Authorization", "")
        result = 401
        if not path.query and auth.startswith("Bearer "):
            raw = auth[7:]
            try:
                claims = s.verify(raw, RS, machine=True)
                principal = (
                    ("user", claims["sub"])
                    if claims.get("sub")
                    else ("client", s.lab.clients["svc"])
                )
                actor = s.actors.get((claims["iss"], principal))
                scopes = claims.get("scope", "")
                if isinstance(scopes, str):
                    scopes = scopes.split()
                result = 403
                for obj in D0["objects"]:
                    if (
                        path.path == "/objects/" + obj["id"]
                        and obj["resource"] == "rs-a"
                        and actor == obj["owner"]
                        and "research:read" in scopes
                    ):
                        if actor == "service:svc":
                            allowed = obj["id"] == "service1" and obj["tenant"] is None
                        else:
                            allowed = any(
                                u["id"] == actor and u["tenant"] == obj["tenant"]
                                for u in D0["users"]
                            )
                        if allowed:
                            result = 200
            except (jwt.PyJWTError, KeyError, ValueError, TypeError):
                result = 401
        self.send_response(result)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if result == 200:
            self.wfile.write(b'{"allowed":true}')


def start_rs(s, server_type):
    srv = server_type(("127.0.0.1", 19445), Resource)
    srv.suite = s
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(s.lab.path / "leaf.pem", s.lab.path / "leaf.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    s.servers[19445] = srv
    threading.Thread(target=srv.serve_forever, daemon=True).start()


def rs(s, token, object_id, query=False):
    # Query negative control is confined to a fresh loopback endpoint with logging disabled.
    url = "https://a.iam.test:19445/objects/" + object_id
    response = s.lab.call(
        "GET",
        url,
        headers={} if query else {"Authorization": "Bearer " + token},
        params={"access_token": token} if query else {},
    )
    return response.status_code

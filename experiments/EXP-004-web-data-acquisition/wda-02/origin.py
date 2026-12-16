"""The only source. One inherited connected socket, no listening address."""
from http.server import BaseHTTPRequestHandler
import json
import socket
import sys
import time
from fixtures import graphs, digest, UA


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        url = "http://" + self.headers["Host"] + self.path
        event = dict(operation_id=self.headers.get("X-Operation"), endpoint=url,
                     method=self.command, received_us=time.monotonic_ns()//1000,
                     agent=self.headers.get("User-Agent"))
        data = nodes.get(url)
        if data is None or event["agent"] != UA:
            print(json.dumps(event), flush=True)
            self.send_error(403)
            return
        body = bodies[data["sha256"]]
        event.update(status=data["status"], bytes=len(body), sha256=digest(body))
        print(json.dumps(event), flush=True)
        self.send_response_only(data["status"])
        self.send_header("Content-Type", data["mime"])
        self.send_header("Content-Length", str(len(body)))
        if data["location"]:
            self.send_header("Location", data["location"])
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    gs, bodies = graphs()
    nodes = gs[sys.argv[1]]["nodes"]
    with socket.socket(fileno=int(sys.argv[2])) as pipe:
        print("ready", flush=True)
        Handler(pipe, ("127.0.0.1", 0), None)

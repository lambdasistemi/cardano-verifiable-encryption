"""Passes requests to a public Koios service and logs the answers a verifier reads.

    koios-recorder.py --upstream URL --log FILE [--port N]

Listens on 127.0.0.1 (port N, or any free port when N is 0) and prints "listening on port P" once
it does. Every request goes to URL unchanged and every answer comes back unchanged, so the program
that asks cannot tell the recorder from the service. The answers of the lookup endpoints that
finished with status 200 are appended to FILE, one JSON object a line: the request (method, path
after /api/v1, body or null), the day, and the response text. A submission, and any request the
service did not answer with 200, are passed on and not logged: the replay serves only what the
verifier read."""
import argparse
import datetime
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PREFIX = "/api/v1"
LOGGED = {"genesis", "asset_history", "tx_info", "tip", "block_info"}
FORWARDED_HEADERS = ("content-type", "accept")
lock = threading.Lock()


def make_handler(upstream, log):
    class Recorder(BaseHTTPRequestHandler):
        def forward(self, method):
            length = int(self.headers.get("content-length") or 0)
            body = self.rfile.read(length) if length else None
            headers = {name: self.headers[name] for name in FORWARDED_HEADERS if self.headers.get(name)}
            request = urllib.request.Request(upstream + self.path, data=body, method=method, headers=headers)
            try:
                with urllib.request.urlopen(request, timeout=60) as answer:
                    status, data, kept = answer.status, answer.read(), answer.headers
            except urllib.error.HTTPError as error:
                status, data, kept = error.code, error.read(), error.headers
            self.send_response(status)
            for name in ("content-type", "content-range"):
                if kept.get(name):
                    self.send_header(name, kept[name])
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            path = self.path[len(PREFIX):] if self.path.startswith(PREFIX) else self.path
            if status == 200 and path.split("?")[0].lstrip("/") in LOGGED:
                entry = {
                    "request": {"method": method, "path": path, "body": body.decode() if body else None},
                    "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
                    "response": data.decode(),
                }
                with lock, open(log, "a") as file:
                    file.write(json.dumps(entry) + "\n")

        def do_GET(self):
            self.forward("GET")

        def do_POST(self):
            self.forward("POST")

        def log_message(self, *arguments):
            pass

    return Recorder


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upstream", required=True)
    parser.add_argument("--log", required=True)
    parser.add_argument("--port", type=int, default=0)
    options = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", options.port), make_handler(options.upstream.rstrip("/"), options.log))
    print(f"listening on port {server.server_port}", flush=True)
    server.serve_forever()


main()

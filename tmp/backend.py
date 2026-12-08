#!/usr/bin/env python3
"""Demo backend for lbproxy: static files + POST /submit, which stores a string in a JSON file.

    python3 backend.py <port> --directory tmp/b1 --name backend1 [--storage storage]

GET  /           static files from --directory (like python3 -m http.server)
POST /submit     body: form field "message" (application/x-www-form-urlencoded)
                 or {"message": "..."} (application/json); stored in <storage>/messages.json
GET  /messages   the stored messages as JSON

Both backends use the same storage folder, so it does not matter which one the proxy picks.
The file is locked (flock) while it is being updated, because two processes write it.
"""
import argparse
import datetime
import fcntl
import functools
import html
import json
import os
import urllib.parse
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY = 64 * 1024
MAX_MESSAGE = 1000


class Handler(SimpleHTTPRequestHandler):
    def __init__(self, *args, name, storage, **kwargs):
        self.backend_name = name
        self.storage_file = os.path.join(storage, "messages.json")
        super().__init__(*args, **kwargs)

    def do_GET(self):
        if self.path.split("?")[0] == "/messages":
            with open(self.storage_file, "a+", encoding="utf-8") as f:
                fcntl.flock(f, fcntl.LOCK_SH)
                f.seek(0)
                data = f.read() or "[]"
            self.send_text(200, data, "application/json")
        else:
            super().do_GET()

    def do_POST(self):
        if self.path.split("?")[0] != "/submit":
            return self.send_text(404, "not found\n")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self.send_text(411, "Content-Length required\n")
        if length < 0 or length > MAX_BODY:
            return self.send_text(413, "body too large\n")
        body = self.rfile.read(length).decode("utf-8", errors="replace")

        if self.headers.get("Content-Type", "").startswith("application/json"):
            try:
                message = json.loads(body).get("message")
            except (ValueError, AttributeError):
                return self.send_text(400, "invalid JSON\n")
        else:
            message = urllib.parse.parse_qs(body).get("message", [None])[0]
        if not isinstance(message, str) or not message.strip():
            return self.send_text(400, "missing \"message\"\n")
        message = message[:MAX_MESSAGE]

        entry = {
            "message": message,
            "backend": self.backend_name,
            "client": self.headers.get("X-Forwarded-For", self.client_address[0]),
            "time": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        }
        self.store(entry)

        if "application/json" in self.headers.get("Accept", ""):
            self.send_text(201, json.dumps(entry, ensure_ascii=False) + "\n", "application/json")
        else:
            page = (f"<!doctype html><meta charset=\"utf-8\"><title>Stored</title>"
                    f"<p>Stored by <b>{html.escape(self.backend_name)}</b>: "
                    f"{html.escape(message)}</p><p><a href=\"/\">Back</a> · "
                    f"<a href=\"/messages\">All messages</a></p>\n")
            self.send_text(201, page, "text/html; charset=utf-8")

    def store(self, entry):
        with open(self.storage_file, "a+", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)       # released when the file is closed
            f.seek(0)
            try:
                messages = json.loads(f.read() or "[]")
            except ValueError:
                messages = []
            messages.append(entry)
            f.seek(0)
            f.truncate()
            json.dump(messages, f, ensure_ascii=False, indent=2)
            f.write("\n")

    def send_text(self, code, text, content_type="text/plain; charset=utf-8"):
        data = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("port", type=int)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--directory", default=".")
    parser.add_argument("--name", default=None, help="shown in responses (default: directory name)")
    parser.add_argument("--storage", default="tmp/storage")
    args = parser.parse_args()

    os.makedirs(args.storage, exist_ok=True)
    name = args.name or os.path.basename(os.path.abspath(args.directory))
    handler = functools.partial(Handler, directory=args.directory, name=name, storage=args.storage)
    server = ThreadingHTTPServer((args.bind, args.port), handler)
    print(f"{name}: http://{args.bind}:{args.port}/  storage={args.storage}/messages.json", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

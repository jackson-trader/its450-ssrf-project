"""
ITS450 SSRF demo - Jackson Trader

Runs three small servers, on this computer only:
    http://localhost:8080   the link preview web server (open this one)
    http://localhost:8081   the normal server (SSRF facts)
    http://localhost:8082   the internal server (hidden from the public internet)

Run:   python server.py   then open http://localhost:8080
Stop:  Ctrl+C

Every secret in this file is fake.
"""

import json
import re
import sys
import threading
import time
from html import unescape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse
from urllib.request import (HTTPDefaultErrorHandler, HTTPErrorProcessor, HTTPHandler,
                            HTTPRedirectHandler, HTTPSHandler, OpenerDirector, UnknownHandler)

HOST = "127.0.0.1"
WEB_PORT, NORMAL_PORT, INTERNAL_PORT = 8080, 8081, 8082
HERE = Path(__file__).parent

# ---------------------------------------------------------------- webpage content

FACTS_PAGE = """<!DOCTYPE html>
<html><head><title>SSRF Facts</title></head>
<body><h1>SSRF Facts</h1>
<p>Server-Side Request Forgery (SSRF) is a web security vulnerability that allows an attacker to choose where a web server sends requests to, making it do the attacker's work.</p>
</body></html>"""

ADMIN_PAGE = """<!DOCTYPE html>
<html><head><title>Internal Admin Panel</title></head>
<body><h1>Internal Admin Panel</h1>
<p>secret_key = FAKE-SECRET-KEY-123</p>
<p>db_password = FAKE-DB-PASSWORD</p>
<p>Only reachable from inside the company network.</p>
</body></html>"""

# Stands in for a cloud metadata service (like 169.254.169.254) that hands out keys.
METADATA = {
    "AccessKeyId": "FAKE-ACCESS-KEY-ID",
    "SecretAccessKey": "FAKE-SECRET-ACCESS-KEY",
    "Token": "FAKE-SESSION-TOKEN",
}


# ---------------------------------------------------------------- logging

# Colors only show in a real terminal, not in the VS Code Output tab.
USE_COLOR = sys.stdout.isatty()
LOG_LOCK = threading.Lock()


def paint(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOR else text


def log(text):
    with LOG_LOCK:
        print(text)


class Handler(BaseHTTPRequestHandler):
    server_name = ""  # shown in the log, set by each subclass

    def send(self, status, body, content_type="text/html; charset=utf-8"):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def send_json(self, obj):
        self.send(200, json.dumps(obj), "application/json")

    def log_message(self, format, *args):
        if self.server_name != "web server" and len(args) == 3:
            # The normal and internal servers report each request they receive, indented under the click
            request = args[0].rsplit(" ", 1)[0]  # "GET /admin" without the HTTP version
            log(f"        [{self.server_name}] received {request}, replied {args[1]}")
            return
        message = format % args
        if message.endswith(" -"):  # the last column is the response size, which is not tracked here
            message = message[:-2]
        log(f"[{self.server_name}] {message}")


class NormalServer(Handler):
    server_name = "normal server"

    def do_GET(self):
        if self.path == "/facts.html":
            self.send(200, FACTS_PAGE)
        else:
            self.send(404, "Not found")


class InternalServer(Handler):
    server_name = "internal server"

    def do_GET(self):
        if self.path == "/admin":
            self.send(200, ADMIN_PAGE)
        elif self.path == "/latest/meta-data/":
            self.send(200, json.dumps(METADATA, indent=2), "application/json")
        else:
            self.send(404, "Not found")


# ---------------------------------------------------------------- fetching URLs

def make_opener(follow_redirects):
    # Only http and https are supported, so neither version can read files on this computer (file://).
    opener = OpenerDirector()
    handlers = [UnknownHandler(), HTTPHandler(), HTTPSHandler(),
                HTTPDefaultErrorHandler(), HTTPErrorProcessor()]
    if follow_redirects:
        handlers.append(HTTPRedirectHandler())
    for h in handlers:
        opener.add_handler(h)
    return opener


VULNERABLE_OPENER = make_opener(follow_redirects=True)
FIXED_OPENER = make_opener(follow_redirects=False)


def fetch(url, opener):
    with opener.open(url, timeout=3) as response:
        return response.status, response.read(20000).decode("utf-8", "replace")


def find(pattern, text):
    match = re.search(pattern, text, re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return unescape(re.sub(r"<[^>]+>", "", match.group(1))).strip()


def page_info(body):
    # The page title, and the first paragraph (or the meta description if there is no paragraph).
    title = find(r"<title[^>]*>(.*?)</title>", body)
    text = (find(r"<p[^>]*>(.*?)</p>", body)
            or find(r"<meta[^>]+name=[\"']description[\"'][^>]+content=[\"'](.*?)[\"']", body))
    return title, text


def vulnerable_preview(url):
    # Fetches any URL it is given and sends the whole raw response back.
    try:
        status, body = fetch(url, VULNERABLE_OPENER)
    except Exception as e:
        return {"ok": False, "error": str(e)}
    title, text = page_info(body)
    return {"ok": True, "status": status, "raw": body, "title": title, "text": text}


# The fix: an allowlist of URL schemes and destinations.
ALLOWED_SCHEMES = {"http", "https"}
ALLOWED_DESTINATIONS = {("localhost", NORMAL_PORT), ("127.0.0.1", NORMAL_PORT)}


def check_url(url):
    parts = urlparse(url)
    if parts.scheme not in ALLOWED_SCHEMES:
        return "only http and https links are allowed"
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return "the port is not valid"
    if (parts.hostname, port) not in ALLOWED_DESTINATIONS:
        return "the host is not on the allowlist"
    return None


def fixed_preview(url):
    reason = check_url(url)
    if reason:
        return {"ok": False, "blocked": True, "reason": reason}
    try:
        status, body = fetch(url, FIXED_OPENER)  # redirects are not followed
    except Exception as e:
        return {"ok": False, "error": str(e)}
    # Only the title and first paragraph are sent back, never the raw response.
    title, text = page_info(body)
    return {"ok": True, "status": status, "title": title, "text": text}


class WebServer(Handler):
    server_name = "web server"

    def from_this_page(self):
        # Only answer previews asked for by this server's own webpage, so a page on
        # another website cannot use this server to send requests.
        host_ok = self.headers.get("Host") in (f"localhost:{WEB_PORT}", f"127.0.0.1:{WEB_PORT}")
        return host_ok and self.headers.get("X-Requested-With") == "demo"

    last_click = None

    def log_message(self, format, *args):
        # Previews are logged by log_click and log_preview instead.
        if not self.path.startswith(("/preview", "/favicon.ico")):
            super().log_message(format, *args)

    def log_click(self, click):
        # A heading the first time each click is seen, so the lines for one click stay together.
        with LOG_LOCK:
            if click != WebServer.last_click:
                WebServer.last_click = click
                print(paint(f"\n[{click}]   {time.strftime('%H:%M:%S')}", "1"))

    def log_preview(self, kind, url, result):
        if result.get("blocked"):
            outcome = "BLOCKED: " + result["reason"]
        elif result.get("ok"):
            outcome = "fetched"
        else:
            outcome = "error"
        label = paint(f"{kind.capitalize():<10}", "31" if kind == "vulnerable" else "32")
        log(f"    {label} {url:<42} -> {outcome}")

    def do_GET(self):
        parts = urlparse(self.path)
        query = parse_qs(parts.query)
        url = query.get("url", [""])[0].strip()
        click = query.get("click", ["?"])[0]
        if parts.path in ("/", "/index.html"):
            WebServer.last_click = None  # the page restarts its click count when it loads
            self.send(200, (HERE / "index.html").read_text(encoding="utf-8"))
        elif parts.path in ("/preview-vulnerable", "/preview-fixed"):
            if not self.from_this_page():
                self.send(403, "Forbidden")
                return
            self.log_click(click)
            if parts.path == "/preview-vulnerable":
                kind, result = "vulnerable", vulnerable_preview(url)
            else:
                kind, result = "fixed", fixed_preview(url)
            self.log_preview(kind, url, result)
            self.send_json(result)
        else:
            self.send(404, "Not found")


# ---------------------------------------------------------------- start the servers

def start(port, handler):
    server = ThreadingHTTPServer((HOST, port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


if __name__ == "__main__":
    start(NORMAL_PORT, NormalServer)
    start(INTERNAL_PORT, InternalServer)
    web_server = ThreadingHTTPServer((HOST, WEB_PORT), WebServer)
    print(f"Open http://localhost:{WEB_PORT}  (Ctrl+C to stop)")
    try:
        web_server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")

#!/usr/bin/env python3
"""Disposable CI-only CONNECT/TLS fixture. Never forwards traffic."""
import http.server
import json
import pathlib
import shutil
import socketserver
import ssl
import sys

root = pathlib.Path(sys.argv[1])
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(sys.argv[2], sys.argv[3])
prefix = "/repos/fredsm/conflux-service-hub/releases"


class ReleaseAPI(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        # A fixture can switch the signed catalog only between operations.
        directory = root / (root / "latest").read_text().strip()
        manifest = json.loads((directory / "manifest.json").read_text())
        tag = manifest["version"]
        files = sorted(p for p in directory.iterdir() if p.is_file())
        assets = {i: p for i, p in enumerate(files, 1)}
        if self.path in (prefix + "/latest", prefix + "/tags/" + tag):
            body = json.dumps(dict(tag_name=tag, draft=False, prerelease=False,
                                   assets=[dict(id=i, name=p.name) for i, p in assets.items()])).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        path = self.path.removeprefix(prefix + "/assets/")
        if self.path.startswith(prefix + "/assets/") and path.isdecimal() and int(path) in assets:
            p = assets[int(path)]
            print(tag, p.name, flush=True)
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(p.stat().st_size))
            self.end_headers()
            with p.open("rb") as asset:
                shutil.copyfileobj(asset, self.wfile)
            return
        self.send_error(404)


class Connect(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(30)
        request = self.rfile.readline(8192)
        if request.split()[:2] != [b"CONNECT", b"api.github.com:443"]:
            return
        for _ in range(64):
            line = self.rfile.readline(8192)
            if line == b"\r\n":
                break
            if not line:
                return
        else:
            return
        self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        self.wfile.flush()
        with tls.wrap_socket(self.connection, server_side=True) as connection:
            ReleaseAPI(connection, self.client_address, self.server)


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True


with Server(("127.0.0.1", 0), Connect) as server:
    pathlib.Path(sys.argv[4]).write_text(str(server.server_address[1]))
    server.serve_forever()

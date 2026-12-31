#!/usr/bin/env python3
"""Native Linux loopback acceptance. Run as a non-root CI service identity."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import http.cookiejar
import http.server
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

HOST = "127.0.0.1"
CIDR = HOST + "/32"


class TCPFixture(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(4096):
            self.request.sendall(data)


class UDPFixture(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


class HTTPFixture(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        assert "Proxy-Authorization" not in self.headers
        body = b"stage11-origin"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class TCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True


class UDPServer(socketserver.ThreadingUDPServer):
    daemon_threads = True


def available(sock_type):
    # Retain reservations until every address has been allocated.
    s = socket.socket(socket.AF_INET, sock_type)
    s.bind((HOST, 0))
    if s.getsockname()[1] in (8443, 8444):
        s.close()
        return available(sock_type)
    return s


def addr(port):
    return f"{HOST}:{port}"


def wait_for(fn, description):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            value = fn()
            if value:
                return value
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.25)
    raise AssertionError("Timed out: " + description)


def exact(sock, n):
    out = b""
    while len(out) < n:
        part = sock.recv(n - len(out))
        assert part, "unexpected EOF"
        out += part
    return out


def header(sock):
    out = b""
    while not out.endswith(b"\r\n\r\n"):
        out += exact(sock, 1)
        assert len(out) <= 32768
    return out


def openssl(directory, *args):
    subprocess.run(["openssl", *args], cwd=directory, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def certs(directory):
    openssl(directory, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "2", "-subj", "/CN=Stage11 CA", "-addext",
            "basicConstraints=critical,CA:TRUE", "-addext",
            "keyUsage=critical,keyCertSign,cRLSign", "-keyout", "ca.key", "-out", "ca.pem")
    for name, usage in (("server", "serverAuth"), ("client", "clientAuth")):
        openssl(directory, "req", "-newkey", "rsa:2048", "-nodes", "-subj",
                "/CN=stage11-" + name, "-keyout", name + ".key", "-out", name + ".csr")
        ext = "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=" + usage + "\n"
        if name == "server":
            ext += "subjectAltName=IP:127.0.0.1\n"
        (directory / (name + ".ext")).write_text(ext)
        openssl(directory, "x509", "-req", "-in", name + ".csr", "-CA", "ca.pem",
                "-CAkey", "ca.key", "-CAcreateserial", "-days", "1", "-extfile",
                name + ".ext", "-out", name + ".pem")


def run(binary, directory, tcp_target, udp_target, http_target):
    certs(directory)
    reserved = [available(socket.SOCK_STREAM) for _ in range(4)] + [available(socket.SOCK_DGRAM)]
    management, ready, tcp, forward, udp = [s.getsockname()[1] for s in reserved]
    for s in reserved:
        s.close()
    env = {k: v for k, v in os.environ.items() if not k.startswith("CONFLUX_")}
    env["CONFLUX_DATABASE"] = str(directory / "db")
    password = "stage11 native test password"
    subprocess.run([binary, "-bootstrap-admin", "admin", "-password-stdin"],
                   input=password + "\n", text=True, env=env, check=True)
    args = [binary, "-listen", addr(management), "-health-listen", addr(ready),
            "-tls-cert", str(directory / "server.pem"), "-tls-key", str(directory / "server.key")]
    approved = dict(CONFLUX_TCP_BINDS=addr(tcp), CONFLUX_UDP_BINDS=addr(udp),
                    CONFLUX_FORWARD_PROXY_BINDS=addr(forward), CONFLUX_ENABLE_INDEPENDENT_INGRESS="true")
    proc = None
    ca = ssl.create_default_context(cafile=str(directory / "ca.pem"))
    ca.set_alpn_protocols(["http/1.1"])
    base = "https://" + addr(management) + "/management/v1"
    csrf = ""
    opener = None
    log = directory / "core.log"

    def api(path, method="GET", body=None, reject=False):
        req = urllib.request.Request(base + path, method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "X-CSRF-Token": csrf})
        try:
            with opener.open(req, timeout=8) as r:
                raw = r.read()
                assert not reject, "unexpected management success: " + path
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            if reject and 400 <= e.code < 500:
                return None
            raise AssertionError(f"{method} {path}: HTTP {e.code}: {e.read().decode(errors='replace')}") from e

    def stop():
        nonlocal proc
        if proc:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
            assert proc.returncode == 0, f"Core exit {proc.returncode}"
            proc = None

    def start(settings, database=None):
        nonlocal proc, opener, csrf
        with log.open("ab") as output:
            proc = subprocess.Popen(args, env={**env, **settings, **({"CONFLUX_DATABASE": str(database)} if database else {})}, stdout=output, stderr=output)
        def health():
            assert proc.poll() is None, "Core exited during startup"
            with urllib.request.urlopen("http://" + addr(ready) + "/internal/ready", timeout=2) as r:
                return json.load(r)["status"] == "ok"
        wait_for(health, "Core readiness")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
            urllib.request.HTTPSHandler(context=ca), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        csrf = ""
        csrf = api("/auth/login", "POST", {"username": "admin", "password": password})["csrf_token"]

    def put(id, kind, config, rev=0):
        key = {"network-endpoint":"network_endpoint","destination-policy":"destination_policy","certificate-profile":"certificate"}.get(kind,kind)
        return api("/connectivity/" + id, "PUT", {"definition": {"id": id, "name": id, "kind": kind, key: config}, "expected_revision": rev})

    def policy(id, ports, protocols):
        rule = {"allowed_hosts":[HOST], "allowed_ports":ports, "allowed_cidrs":[CIDR], "allow_loopback":True,
                "routes":[{"id":p+"-route","protocol":p,"hosts":[HOST],"ports":ports,"cidrs":[CIDR]} for p in protocols]}
        put(id,"destination-policy",rule)

    def draft(id, kind, ep=None, **extra):
        refs = [id+"-edge", id+"-policy"]
        s = {"listener_id":refs[0], "destination_policy_id":refs[1], "idle_seconds":5,
             "max_duration_seconds":30,"max_sessions":4,"max_bytes_per_session":65536, **extra}
        if ep:
            refs.append(ep)
            s["endpoint_id"]=ep
        if kind != "udp-proxy":
            s["connect_timeout_seconds"]=3
        body = {"base_revision":0,"expected_token":"","definition":{"apiVersion":"conflux/v1alpha1",
            "id":id,"name":id,"type":kind,"runtime":"embedded","enabled":True,"resourceRefs":refs,"settings":s}}
        return api("/flux-drafts/"+id,"PUT",body)["token"]

    def observed():
        return {r["id"]:r for r in api("/connectivity-diagnostics")["listeners"]}

    def running():
        rows = observed()
        return all(rows.get(id+"-edge",{}).get("state")=="running" for id in ("tcp","udp","forward"))

    def proxy(alpn="http/1.1", enrolled=True):
        ctx = ssl.create_default_context(cafile=str(directory/"ca.pem"))
        if enrolled:
            ctx.load_cert_chain(str(directory/"client.pem"),str(directory/"client.key"))
        ctx.set_alpn_protocols([alpn])
        with socket.create_connection((HOST,forward),timeout=4) as raw:
            return ctx.wrap_socket(raw,server_hostname=HOST)

    def mixed_load():
        duration = int(os.environ.get("CONFLUX_STAGE13_SOAK_SECONDS", "8"))
        assert 5 <= duration <= 3600, "soak must be 5..3600 seconds"
        deadline = time.monotonic() + duration
        abort = threading.Event()

        def tcp_cycle():
            with socket.create_connection((HOST, tcp), timeout=4) as s:
                s.sendall(b"stage13-tcp")
                assert exact(s, 11) == b"stage13-tcp"

        # Reuse the UDP source socket to stay within active session limits;
        # renew periodically before its admitted 30-second lifetime expires.
        udp_socket = None
        udp_born = 0
        def udp_cycle():
            nonlocal udp_socket, udp_born
            if udp_socket is None or time.monotonic() - udp_born >= 15:
                if udp_socket is not None:
                    udp_socket.close()
                udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                udp_socket.settimeout(4)
                udp_born = time.monotonic()
            udp_socket.sendto(b"stage13-udp", (HOST, udp))
            assert udp_socket.recvfrom(1200) == (b"stage13-udp", (HOST, udp))

        def forward_cycle():
            with proxy() as s:
                s.sendall(f"GET http://{addr(http_target)}/ HTTP/1.1\r\nHost: {addr(http_target)}\r\n\r\n".encode())
                response = http.client.HTTPResponse(s)
                response.begin()
                assert response.status == 200 and response.read() == b"stage11-origin"

        def observe_cycle():
            d = api("/observability")
            assert d["components"]["core"] == "ready", d
            assert d["database"]["max_connections"] == 1, d
            pool = d.get("listeners", {}).get("network_resources")
            if pool:
                assert pool["active_sessions"] <= pool["limits"]["sessions"], pool
                assert pool["reserved_buffer_bytes"] <= pool["limits"]["buffer_bytes"], pool

        def lane(action):
            count = 0
            try:
                while not abort.is_set() and (count == 0 or time.monotonic() < deadline):
                    action()
                    count += 1
                    abort.wait(0.35)
                return count
            except Exception:
                abort.set()
                raise

        try:
            with ThreadPoolExecutor(max_workers=4) as executor:
                tasks = [executor.submit(lane, fn) for fn in (tcp_cycle, udp_cycle, forward_cycle, observe_cycle)]
                counts = [task.result() for task in tasks]
            assert all(n >= 2 for n in counts), counts
            print(f"Stage 13 mixed load {duration}s: TCP, UDP, HTTPS Forward, management operations {counts}")
        finally:
            if udp_socket is not None:
                udp_socket.close()

    def maintenance(*options):
        # The native CLI emits bounded safe JSON, never master key bytes.
        result = subprocess.run([binary, *options], env=env, check=True,
                                capture_output=True, text=True, timeout=60)
        return json.loads(result.stdout)

    try:
        start({})
        # The server owns this route; the new console asset is actually embedded.
        with opener.open("https://"+addr(management)+"/ui/network-services.js",timeout=5) as r:
            assert b"networkDraftDefinition" in r.read()
        api("/vault","POST",{"id":"ca","name":"CA","type":"certificate","value":(directory/"ca.pem").read_text()})
        api("/vault","POST",{"id":"pair","name":"Keypair","type":"tls-keypair","value":{
            "certificate_pem":(directory/"server.pem").read_text(),"private_key_pem":(directory/"server.key").read_text()}})
        put("trust","trust",{"mode":"custom","authorities":[{"ref":"vault://ca","version":1}]})
        put("server-cert","certificate-profile",{"usage":"server","material":{"ref":"vault://pair","version":1},
            "trust_profile_id":"trust","names":[HOST]})
        listeners = {}
        for id,protocol,port in (("tcp","tcp",tcp),("udp","udp",udp),("forward","forward-proxy",forward)):
            listeners[id] = {"address":addr(port),"protocol":protocol,"enabled":False,
                "network":{"flux_id":id,"source_cidrs":[CIDR]}}
        listeners["forward"].update(certificate_profile_id="server-cert",client_trust_profile_id="trust")
        for id,l in listeners.items():
            put(id+"-edge","listener",l)
            api("/connectivity/"+id+"-edge","PUT",{"definition":{"id":id+"-edge","name":id+"-edge",
                "kind":"listener","listener":{**l,"enabled":True}},"expected_revision":1},reject=True)
        for id,target in (("tcp",tcp_target),("udp",udp_target)):
            put(id+"-target","network-endpoint",{"protocol":id,"host":HOST,"port":target})
            policy(id+"-policy",[target],[id])
        policy("forward-policy",[tcp_target,http_target],["tcp"])
        tokens = {"tcp":draft("tcp","tcp-proxy","tcp-target",tls_mode="plain"),
                  "udp":draft("udp","udp-proxy","udp-target",max_datagram_bytes=1200,max_packets_per_second=50),
                  "forward":draft("forward","http-forward-proxy",allow_connect=True,allow_socks5=True)}
        for id,token in tokens.items():
            check = api("/flux-drafts/"+id+"/validate","POST",{"token":token})
            assert check["configuration_valid"] and not check["activatable"] and not check["network_tested"],check
        stop()
        start(approved)
        for id,l in listeners.items():
            put(id+"-edge","listener",{**l,"enabled":True},1)
        api("/clients","POST",{"id":"network-client","name":"Network client"})
        api("/clients/network-client","PATCH",{"enabled":True})
        scopes=[{"resource":"flux:forward","action":a} for a in ("invoke","connect")]
        api("/clients/network-client/certificates","POST",{"label":"native","trust_profile_id":"trust",
            "certificate_pem":(directory/"client.pem").read_text(),"expires_in_seconds":3600})
        api("/policies/forward-allow","PUT",{"name":"Forward allow","enabled":True,
            "expected_revision":0,"rules":[{"effect":"allow",**scopes[0],"methods":["GET"]},
            {"effect":"allow",**scopes[1],"methods":["PROXY_CONNECT","SOCKS5_CONNECT"]}]})
        api("/clients/network-client/policies/forward-allow","PUT")
        for id,token in tokens.items():
            check=api("/flux-drafts/"+id+"/validate","POST",{"token":token})
            assert check["activatable"] and not check["network_tested"],check
            result=api("/flux-drafts/"+id+"/activate","POST",{"token":token})
            assert result["activation"]=="applied",result
        wait_for(running,"network listeners")
        rows=observed()
        assert rows["tcp-edge"]["ownership"]==rows["forward-edge"]["ownership"]=="independent",rows
        assert rows["udp-edge"]["ownership"]=="embedded",rows
        with socket.create_connection((HOST,tcp),timeout=4) as s:
            s.sendall(b"native TCP")
            assert exact(s,10)==b"native TCP"
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.settimeout(4)
            s.sendto(b"native UDP",(HOST,udp))
            assert s.recvfrom(1200)==(b"native UDP",(HOST,udp))
        with proxy() as s:
            s.sendall(f"GET http://{addr(http_target)}/ HTTP/1.1\r\nHost: {addr(http_target)}\r\nProxy-Authorization: fixture\r\n\r\n".encode())
            response=http.client.HTTPResponse(s)
            response.begin()
            assert response.status==200 and response.read()==b"stage11-origin"
        try:
            with proxy(enrolled=False) as s:
                s.sendall(f"GET http://{addr(http_target)}/ HTTP/1.1\r\nHost: {addr(http_target)}\r\n\r\n".encode())
                assert not s.recv(100).startswith(b"HTTP/1.1 200"),"anonymous proxy admitted"
        except (ssl.SSLError,ConnectionError):
            pass
        with proxy() as s:
            s.sendall(f"CONNECT {addr(tcp_target)} HTTP/1.1\r\nHost: {addr(tcp_target)}\r\n\r\n".encode())
            assert header(s).startswith(b"HTTP/1.1 200")
            s.sendall(b"tunnel")
            assert exact(s,6)==b"tunnel"
        with proxy("socks5") as s:
            assert s.selected_alpn_protocol()=="socks5"
            s.sendall(b"\x05\x01\x00")
            assert exact(s,2)==b"\x05\x00"
            s.sendall(b"\x05\x01\x00\x01"+socket.inet_aton(HOST)+tcp_target.to_bytes(2,"big"))
            assert exact(s,10)[:2]==b"\x05\x00"
            s.sendall(b"socks")
            assert exact(s,5)==b"socks"
        with proxy() as s:
            s.sendall(f"CONNECT {addr(management)} HTTP/1.1\r\nHost: {addr(management)}\r\n\r\n".encode())
            assert header(s).startswith(b"HTTP/1.1 403")
        diagnostics=api("/connectivity-diagnostics")
        assert diagnostics["network_resources"]["peak_sessions"]>0
        assert diagnostics["network_security"]["tracked_sources"]>0
        assert next(r for r in diagnostics["listeners"] if r["id"]=="forward-edge")["counters"]["policy_denied"]>0
        mixed_load()
        # Capture committed WAL data and all registered Vault keys while the
        # original process still owns the source DB; stage without overwriting.
        health_result = maintenance("--maintenance=check")
        assert health_result["integrity_ok"] and health_result["schema"] == 28
        bundle = directory / "operational-recovery"
        staged = directory / "staged-recovery"
        assert maintenance("--maintenance=backup", "--maintenance-kind=recovery", "--maintenance-confirm",
                           "--maintenance-destination=" + str(bundle))["verified"]
        assert maintenance("--maintenance=verify", "--maintenance-source=" + str(bundle))["verified"]
        assert maintenance("--maintenance=restore", "--maintenance-confirm", "--maintenance-source=" + str(bundle),
                           "--maintenance-destination=" + str(staged))["verified"]
        stop()
        # Boot the staged copy in isolation and prove the recovered Vault TLS
        # material and persisted service policies work. Original stays intact.
        start(approved, staged / "conflux.db")
        wait_for(running, "recovered network listeners")
        with proxy() as s:
            s.sendall(f"GET http://{addr(http_target)}/ HTTP/1.1\r\nHost: {addr(http_target)}\r\n\r\n".encode())
            response = http.client.HTTPResponse(s)
            response.begin()
            assert response.status == 200 and response.read() == b"stage11-origin"
        stop()
        start(approved)
        wait_for(running,"restored network listeners")
        for id in tokens:
            api("/fluxes/"+id+"/enabled","POST",{"enabled":False,"expected_revision":1})
        wait_for(lambda: all(r["state"]!="running" for r in observed().values()),"retired listeners")
        wait_for(lambda: api("/connectivity-diagnostics")["network_resources"]["active_sessions"]==0,"released sessions")
        stop()
        print("Stage 11 native network approval, TLS, TCP, UDP, HTTP, CONNECT, SOCKS5, restart, mixed-load, operational backup and recovery, and retirement passed.")
    finally:
        try:
            stop()
        finally:
            if log.exists():
                print(log.read_text(errors="replace"))


def main():
    assert sys.platform == "linux" and os.geteuid() != 0, "unprivileged Linux required"
    os.umask(0o077)
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    with tempfile.TemporaryDirectory(prefix="cfx11-") as tmp, TCPServer((HOST,0),TCPFixture) as tcp, UDPServer((HOST,0),UDPFixture) as udp, http.server.ThreadingHTTPServer((HOST,0),HTTPFixture) as http_origin:
        servers = (tcp,udp,http_origin)
        for server in servers:
            threading.Thread(target=server.serve_forever,daemon=True).start()
        try:
            run(binary,Path(tmp),tcp.server_address[1],udp.server_address[1],http_origin.server_address[1])
        finally:
            for server in servers:
                server.shutdown()


if __name__ == "__main__":
    main()

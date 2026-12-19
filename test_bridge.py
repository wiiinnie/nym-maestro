"""Bridge upgrade: agent-side parsing/validation/runner rendering and the pure
parts of bridge_rollout.py. The step mechanics themselves (real upstream nginx +
NTM scripts) need root + iptables + nginx and were exercised in a Debian
container, not here. Run: .venv/bin/python test_bridge.py"""
import hashlib
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
TMP = Path(tempfile.mkdtemp())
os.environ["MAESTRO_AGENT_CERTDIR"] = str(TMP / "agent")
os.environ["MAESTRO_AGENT_PORT"] = "8484"
os.environ["MAESTRO_BRIDGE_DIR"] = str(TMP / "bridge")
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "agent"))
import agent  # noqa: E402
import bridge_rollout as br  # noqa: E402

ok = fail = 0


def check(label, cond):
    global ok, fail
    if cond:
        ok += 1; print(f"  pass  {label}")
    else:
        fail += 1; print(f"  FAIL  {label}")


# 1. ss parsing
SS = '''udp   UNCONN 0      0            0.0.0.0:4443       0.0.0.0:*    users:(("nym-bridge",pid=811,fd=9))
udp   UNCONN 0      0            0.0.0.0:51822      0.0.0.0:*
tcp   LISTEN 0      511          0.0.0.0:80         0.0.0.0:*    users:(("nginx",pid=700,fd=6),("nginx",pid=699,fd=6))
tcp   LISTEN 0      511             [::]:8443          [::]:*    users:(("nginx",pid=700,fd=8))
tcp   LISTEN 0      511          0.0.0.0:9001       0.0.0.0:*    users:(("nginx",pid=700,fd=9))
tcp   LISTEN 0      128          0.0.0.0:443        0.0.0.0:*    users:(("nym-bridge",pid=811,fd=10))
tcp   LISTEN 0      128          0.0.0.0:4443       0.0.0.0:*    users:(("nym-bridge",pid=811,fd=11))
tcp   LISTEN 0      128          0.0.0.0:4422       0.0.0.0:*    users:(("nym-bridge",pid=811,fd=12))
tcp   LISTEN 0      128          0.0.0.0:2222       0.0.0.0:*    users:(("sshd",pid=1,fd=3))
tcp   LISTEN 0      128          0.0.0.0:44430      0.0.0.0:*    users:(("other",pid=5,fd=3))
'''
L = agent.parse_ss_listeners(SS)
check("ss: nginx on 80 (deduped), v6 socket parsed, unnamed socket kept as '?'",
      ("tcp", 80, "nginx") in L and ("tcp", 8443, "nginx") in L and ("udp", 51822, "?") in L)
check("ss: garbage in, empty out", agent.parse_ss_listeners("Netid State\nnonsense") == set())

# 2. the guide's Validate step
by = {c["name"]: c for c in agent.bridge_expectations(L, 8443)}
check("expectations: all gating listeners pass",
      all(c["ok"] for c in by.values() if c["gate"]))
c2222 = by["nym-bridge on tcp/2222"]
check("expectations: 2222 held by sshd is a warning, not a failure",
      c2222["ok"] is False and c2222["gate"] is False and "sshd" in c2222["detail"])
check("expectations: :44430 is not :4443",
      not agent.bridge_expectations({("tcp", 44430, "nym-bridge")}, 8443)[4]["ok"])
pre = {c["name"]: c for c in agent.bridge_expectations(
    {("tcp", 443, "nginx"), ("tcp", 80, "nginx"), ("udp", 4443, "nym-bridge")}, 8443)}
check("expectations: before the upgrade 8443 and bridge/443 fail, with who holds 443",
      not pre["nginx on tcp/8443"]["ok"] and not pre["nym-bridge on tcp/443"]["ok"]
      and "nginx" in pre["nym-bridge on tcp/443"]["detail"])
check("expectations: keeping nginx on 443 drops the bridge/443 expectation",
      "nym-bridge on tcp/443" not in {c["name"] for c in agent.bridge_expectations(L, 443)})

# 3. runner renders to valid python and survives hostile params
rp = {"state_file": "/s", "log_file": "/l", "work_dir": "/w", "hostname": "a.example.org",
      "email": 'x"\'\\n@example.org', "https_port": 8443, "agent_port": 8484,
      "webroot": "/var/www", "steps": ["nginx"], "scripts": {}, "node_cfg": None}
src = agent.render_bridge_runner(rp)
compile(src, "runner", "exec")
check("runner compiles and carries params only as base64",
      "@PARAMS@" not in src and "example.org" not in src)
check("runner hands the live page to the nginx script and guards the agent port",
      "landing-page.html" in src and "ensure_agent_rule" in src
      and src.index('ensure_agent_rule("before")') < src.index('"configure_network_firewall"'))
check("runner waits for the dpkg lock (POSIX lockf, like dpkg) and retries the bridge step",
      "fcntl.lockf" in src and src.count("wait_dpkg()") >= 2 and "lock was locked by" in src)
check("runner child output goes to the log file, never a pipe",
      "stdout=lf" in src and "stdout=subprocess.PIPE" not in src)

# 4. act_bridge_upgrade refuses bad input before staging anything
good = {"hostname": "nym-exit-xx01.example.org", "email": "ops@example.org"}


def up(**kw):
    return agent.act_bridge_upgrade(dict(good, **kw))


check("upgrade: bad hostname", "hostname" in up(hostname="../etc").get("error", ""))
check("upgrade: bad email", "email" in up(email="nope").get("error", ""))
check("upgrade: https port equal to the agent port is refused",
      "move the agent port" in up(https_port=8484).get("error", ""))
check("upgrade: reserved https port", up(https_port=8080).get("ok") is False)
check("upgrade: unknown step", "steps" in up(steps=["nginx", "rm -rf"]).get("error", ""))
check("upgrade: hostile node_id", "node_id" in up(node_id="../../x", steps=["ntm"]).get("error", ""))
r = up(steps=["ntm"], scripts={"ntm": {"content": "#!/bin/bash\necho hi\n", "sha256": "0" * 64}})
check("upgrade: sha256 mismatch refused", "sha256 mismatch" in r.get("error", ""))
r = up(steps=["ntm"], scripts={"ntm": {"content": "echo no shebang", "sha256": "x"}})
check("upgrade: script without content/shebang refused", "no script content" in r.get("error", ""))
bad = "#!/bin/bash\nif then fi (\n"
r = up(steps=["ntm"], scripts={"ntm": {"content": bad,
                                       "sha256": hashlib.sha256(bad.encode()).hexdigest()}})
check("upgrade: script failing bash -n refused", "bash -n" in r.get("error", ""))
check("nothing was staged by the refused calls",
      not (Path(agent.BRIDGE_DIR) / "network-tunnel-manager.sh").exists()
      and not Path(agent.BRIDGE_RUNNER).exists())
st = agent.act_bridge_upgrade_status({})
check("status without a run is clean", st.get("ok") is True and st.get("state") is None)
bs = agent.act_bridge_status({"https_port": 8443})
check("bridge_status is read-only-safe on a box without ss/nginx",
      bs.get("ok") is True and bs.get("passed") is False and bs.get("agent_port") == 8484)
check("bridge actions are registered",
      all(a in agent.EXEC_ACTIONS for a in ("bridge_status", "bridge_upgrade", "bridge_upgrade_status")))

# 4b. which nginx file holds 443
NT = """# configuration file /etc/nginx/nginx.conf:
http { include /etc/nginx/sites-enabled/*; }
# configuration file /etc/nginx/sites-enabled/nym-exit-xx01.example.org:
server { listen 80; listen [::]:80; }
# configuration file /etc/nginx/sites-enabled/nym-exit-xx01.example.org-ssl:
server {
    listen 8443 ssl;
    listen [::]:8443 ssl;
}
# configuration file /etc/nginx/sites-enabled/old-manual:
server {
    listen 443 ssl; # managed by Certbot
    listen [::]:443 ssl ipv6only=on;
    # listen 9999;
    listen unix:/run/x.sock;
    listen 127.0.0.1:8081;
}
"""
NL = agent.parse_nginx_listen(NT)
check("nginx -T: ports and files parsed, comments and unix sockets ignored",
      sorted({(l["file"].rsplit("/", 1)[-1], l["port"]) for l in NL}) ==
      [("nym-exit-xx01.example.org", 80), ("nym-exit-xx01.example.org-ssl", 8443),
       ("old-manual", 443), ("old-manual", 8081)])
check("a vhost the Nym script does not manage is named once",
      agent.nginx_foreign_listeners(NL, "nym-exit-xx01.example.org")
      == ["/etc/nginx/sites-enabled/old-manual"])
before_up = agent.parse_nginx_listen(
    "# configuration file /etc/nginx/sites-enabled/nym-exit-xx01.example.org-ssl:\n listen 443 ssl;\n"
    "# configuration file /etc/nginx/sites-enabled/default:\n listen 443 ssl;\n")
check("443 in the script's own vhost files is not foreign (the script replaces them)",
      agent.nginx_foreign_listeners(before_up, "nym-exit-xx01.example.org") == [])

# 5. rollout script: pinned upstream hashes
try:
    br.verify_script("ntm", "#!/bin/bash\n# tampered\n")
    raised = False
except SystemExit as e:
    raised = "upstream changed" in str(e)
check("rollout: an unreviewed upstream script stops the run", raised)
sha, changed = br.verify_script("ntm", "#!/bin/bash\n# tampered\n", accept_change=True)
check("rollout: …unless explicitly accepted, and it is flagged", changed is True and len(sha) == 64)
check("rollout: agent and script agree on the script filenames",
      {k: v[0] for k, v in br.UPSTREAM.items()} == agent.BRIDGE_SCRIPTS
      and tuple(br.STEPS) == agent.BRIDGE_STEPS)
check("rollout: version gate (0.12.18: safe nginx rollback, announce without script)",
      br.version_tuple("0.12.17") < br.MIN_AGENT <= br.version_tuple("0.12.18")
      and br.version_tuple(None) < br.MIN_AGENT)
check("rollout: version gate matches the agent", br.version_tuple(agent.AGENT_VERSION) >= br.MIN_AGENT_ANNOUNCE)

# 6. rollout script: outside view
node = {"ip": "192.0.2.10", "hostname": "nym-exit-xx01.example.org", "name": "XX01"}
page = b"<html>landing</html>"


class R:
    def __init__(self, code, content=b""):
        self.status_code, self.content = code, content


def get_ok(url, **kw):
    return R(200, page) if url.startswith("http://") else R(404)


def tls_good(addr, port, servername=None):
    return {"verified": True, "group": "X25519MLKEM768", "sig": "ecdsa_secp384r1_sha384", "error": None}


NOV6 = lambda: False  # noqa: E731
ext = br.external_checks(node, 8443, hashlib.sha256(page).hexdigest(),
                         _tcp=lambda ip, p: p != 2222, _get=get_ok, _tls=tls_good, _have_v6=NOV6)
check("external: all gates pass, closed 2222 only warns",
      br.gates_pass(ext) and any(not c["ok"] and not c["gate"] and "2222" in c["name"] for c in ext))
ext = br.external_checks(node, 8443, "f" * 64, _tcp=lambda ip, p: True, _get=get_ok, _tls=tls_good)
check("external: a replaced landing page fails", not br.gates_pass(ext))
ext = br.external_checks(node, 8443, None, _tcp=lambda ip, p: p not in (443, 8443), _get=get_ok,
                         _tls=tls_good)
closed = [c for c in ext if not c["ok"] and c["gate"]]
check("external: provider-blocked 443/8443 fail with a firewall hint",
      len(closed) == 2 and all("provider firewall" in c["detail"] for c in closed))


def get_tls_fail(url, **kw):
    if url.startswith("https://"):
        raise OSError("certificate verify failed")
    return R(200, page)


ext = br.external_checks(node, 8443, None, _tcp=lambda ip, p: True, _get=get_tls_fail, _tls=tls_good)
check("external: a bad certificate on 8443 fails", not br.gates_pass(ext))


# 7. TLS upgrade (Dec 2026): certificates, announcement, outside view
print("\n# TLS upgrade")
X509_EC = """Certificate:
    Data:
        Validity
            Not Before: Dec 18 08:00:00 2026 GMT
            Not After : Dec 24 07:59:59 2026 GMT
        Subject Public Key Info:
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (384 bit)
                ASN1 OID: secp384r1
                NIST CURVE: P-384
        X509v3 extensions:
            X509v3 Subject Alternative Name: critical
                IP Address:192.0.2.10, IP Address:2001:DB8:0:0:0:0:0:1
"""
X509_RSA = """        Validity
            Not After : Jan  4 10:00:00 2027 GMT
            Public Key Algorithm: rsaEncryption
            X509v3 Subject Alternative Name: 
                DNS:nym-exit-xx01.example.org
"""
xi = agent.parse_x509_text(X509_EC)
import calendar  # noqa: E402
check("x509: expiry, IPs in canonical form (openssl prints IPv6 expanded), curve",
      xi["not_after"] == calendar.timegm((2026, 12, 24, 7, 59, 59, 0, 0, 0))
      and xi["ips"] == ["192.0.2.10", "2001:db8::1"] and xi["key"] == "secp384r1")
xr = agent.parse_x509_text(X509_RSA)
check("x509: RSA, single-digit day, DNS SAN",
      xr["key"] == "RSA" and xr["dns"] == ["nym-exit-xx01.example.org"]
      and xr["not_after"] == calendar.timegm((2027, 1, 4, 10, 0, 0, 0, 0, 0)))
check("x509: garbage gives empty fields", agent.parse_x509_text("nonsense")["not_after"] is None)

CFG = """[host]
public_ips = [
    '192.0.2.10',
    '2001:DB8::1',
]
hostname = 'nym-exit-xx01.example.org'

[mixnet]
bind_address = '[::]:1789'
"""
check("config: public_ips from config.toml, canonical", agent.nym_config_public_ips(CFG) == ["192.0.2.10", "2001:db8::1"])
check("config: no public_ips -> None", agent.nym_config_public_ips("[host]\nhostname = 'x'\n") is None)

NOW = calendar.timegm((2026, 12, 20, 0, 0, 0, 0, 0, 0))
TLS = {"ip_cert": xi, "lego_timer": True,
       "host_certs": [{"name": "nym-exit-xx01.example.org", "not_after": NOW + 80 * 86400, "key": "secp384r1"}]}
ANN = {"wss_port": 9001, "ips": ["192.0.2.10", "2001:db8::1"]}
H = "nym-exit-xx01.example.org"


def te(tls=TLS, ann=ANN, **kw):
    return {c["name"]: c for c in agent.tls_expectations(tls, ann, H, now=NOW, **kw)}


check("tls checks: all pass for an upgraded node", all(c["ok"] for c in te().values()))
c = te(ann={"wss_port": None, "ips": ["192.0.2.10", "2001:db8::2"]})
check("tls checks: uncovered address and missing WSS announce fail and name the address",
      not c["IP address certificate covers every announced address"]["ok"]
      and "2001:db8::2" in c["IP address certificate covers every announced address"]["detail"]
      and not c["nym-node announces WSS on 9001"]["ok"])
c = te(tls=dict(TLS, lego_timer=False, ip_cert=dict(xi, not_after=NOW + 3600)))
check("tls checks: stopped renewal timer and < 1 day left fail",
      not c["lego-renew.timer active"]["ok"]
      and not c["IP address certificate valid for more than a day"]["ok"])
c = te(tls=dict(TLS, host_certs=[{"name": H, "not_after": NOW + 9e6, "key": "prime256v1"}]))
check("tls checks: P-256 hostname certificate fails", not c[f"certificate for {H} is P-384"]["ok"])
c = te(tls=dict(TLS, ip_cert=None))
check("tls checks: before the upgrade the missing IP certificate fails (rollout then runs)",
      not c["IP address certificate (lego) present"]["ok"]
      and "IP address certificate covers every announced address" not in c)
c = te(ip_copy_ok=False)
check("tls checks: a stale IP-access page copy only warns",
      c["landing page copy for IP access is current"]["gate"] is False)

# runner: the nginx script must never announce on its own
src = agent.render_bridge_runner(dict(rp, steps=["nginx", "announce"]))
compile(src, "runner", "exec")
check("runner: nginx script gets NYM_NODE pointing nowhere, PUBLIC_IP/IPV6 from the node config",
      "NYM_NODE=NO_ANNOUNCE" in src and 'env["PUBLIC_IPV6"]' in src
      and '"PUBLIC_IP", "PUBLIC_IPV6", "NYM_NODE", "MODE"' in src)
check("runner: announce uses the real --id, keeps the addresses, needs a covering certificate",
      '"--id", P["nym_id"]' in src and '"--announce-wss-port", "9001"' in src
      and "does not cover" in src and src.index("cert_ips(IP_CERT)") < src.index('"--init-only"'))
check("runner: the IP-access copy of the page is kept identical", "sync_ip_copy()" in src)
check("steps: announce sits between bridge and ntm",
      agent.BRIDGE_STEPS == ("nginx", "bridge", "announce", "ntm"))

# _tls_run_params: everything comes from the node itself
NODES = TMP / "nym-nodes"
(NODES / "xx01" / "config").mkdir(parents=True)
(NODES / "xx01" / "config" / "config.toml").write_text(CFG)
FAKEBIN = TMP / "fakebin"
FAKEBIN.mkdir()
NYMBIN = FAKEBIN / "nym-node"
NYMBIN.write_text("#!/bin/sh\nexit 0\n")
NYMBIN.chmod(0o755)
agent.NYM_NODES_DIR = str(NODES)
_orig = (agent._read_execstart, agent.resolve_service)
EXEC = [f"{NYMBIN} run --id xx01 --deny-init --mode exit-gateway --accept-operator-terms-and-conditions"]
agent._read_execstart = lambda svc: ("/etc/systemd/system/nym-node.service", "", EXEC[0])
agent.resolve_service = lambda: "nym-node.service"
run, err = agent._tls_run_params({"public_ip": "192.0.2.10"}, "xx01", True)
check("run params: v4 + v6 from config, id from ExecStart, binary + service",
      err is None and run["public_ipv6"] == "2001:db8::1" and run["nym_id"] == "xx01"
      and run["announce_ips"] == ["192.0.2.10", "2001:db8::1"] and run["nym_bin"] == str(NYMBIN))
_, err = agent._tls_run_params({"public_ip": "192.0.2.10"}, "other-id", True)
check("run params: registry id that differs from ExecStart --id is refused", "registry says" in (err or ""))
_, err = agent._tls_run_params({"public_ip": "198.51.100.1"}, "xx01", True)
check("run params: registry IP not announced by the node is refused", "not among" in (err or ""))
_, err = agent._tls_run_params({"public_ip": "2001:db8::1"}, "xx01", True)
check("run params: public_ip must be IPv4", "public_ip" in (err or ""))
EXEC[0] = f"{NYMBIN} run --id xx01 --public-ips 192.0.2.10"
_, err = agent._tls_run_params({"public_ip": "192.0.2.10"}, "xx01", True)
check("run params: --public-ips in ExecStart would override the config -> refused", "--public-ips" in (err or ""))
_, err = agent._tls_run_params({"public_ip": "192.0.2.10"}, "xx01", False)
check("run params: …but the nginx step alone does not care", err is None)
EXEC[0] = "/nonexistent/nym-node run --id xx01"
_, err = agent._tls_run_params({"public_ip": "192.0.2.10"}, "xx01", True)
check("run params: non-executable binary refused", "not executable" in (err or ""))
(NODES / "xx01" / "config" / "config.toml").write_text(
    CFG.replace("'2001:DB8::1',", "'2001:DB8::1', '2001:db8::2',"))
EXEC[0] = f"{NYMBIN} run --id xx01"
_, err = agent._tls_run_params({"public_ip": "192.0.2.10"}, "xx01", True)
check("run params: two IPv6 addresses are refused", "at most one IPv6" in (err or ""))
(NODES / "xx01" / "config" / "config.toml").write_text(CFG)
r = up(steps=["announce"], public_ip="192.0.2.10", node_id="other-id")
check("upgrade: the announce step refuses before staging anything", r.get("ok") is False
      and "registry says" in r.get("error", "") and not Path(agent.BRIDGE_RUNNER).exists())
# a run with the announce step must get past staging (announce has no script);
# systemd-run is what stops it on this machine
NTM_SRC = "#!/bin/bash\necho ntm\n"
r = up(steps=["announce", "ntm"], public_ip="192.0.2.10", node_id="xx01",
       scripts={"ntm": {"content": NTM_SRC, "sha256": hashlib.sha256(NTM_SRC.encode()).hexdigest()}})
check("upgrade: announce needs no script — staging passes, only systemd-run is missing here",
      "no script content" not in r.get("error", "") and "systemd-run" in r.get("error", ""))
agent._read_execstart, agent.resolve_service = _orig

# the announce step end to end, against a fake nym-node API, openssl, systemctl, nym-node
import http.server  # noqa: E402
import json  # noqa: E402
import subprocess  # noqa: E402
import threading  # noqa: E402

API = {"wss": None, "ips": ["192.0.2.10", "2001:db8::1"], "after_restart": 9001}


class FakeApi(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        restarted = (TMP / "restarted").exists()
        if self.path.endswith("/mixnet-websockets"):
            body = {"ws_port": 9000, "wss_port": API["after_restart"] if restarted else API["wss"]}
        else:
            body = {"data": {"ip_address": API["ips_after"] if restarted and API.get("ips_after") else API["ips"]}}
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeApi)
threading.Thread(target=srv.serve_forever, daemon=True).start()
SAN = TMP / "san.txt"
CALLS = TMP / "calls.txt"
(FAKEBIN / "openssl").write_text(
    f'#!/bin/sh\ncase "$*" in *-checkend*) exit 0;; *subjectAltName*) echo "X509v3 Subject Alternative Name:"; '
    f'echo "    $(cat {SAN})"; exit 0;; esac\nexit 1\n')
(FAKEBIN / "systemctl").write_text(f'#!/bin/sh\necho "systemctl $*" >> {CALLS}\n'
                                   f'[ "$1" = restart ] && touch {TMP / "restarted"}\nexit 0\n')
NYMBIN.write_text(f'#!/bin/sh\necho "nym-node $*" >> {CALLS}\n'
                  f'printf "\\nannounce_wss_port = 9001\\n" >> {NODES / "xx01" / "config" / "config.toml"}\n')
for f in ("openssl", "systemctl"):
    (FAKEBIN / f).chmod(0o755)


def announce_run(san, wss=None, after_restart=9001, ips=("192.0.2.10", "2001:db8::1")):
    for f in ("restarted", "calls.txt", "state.json", "log.txt"):
        (TMP / f).unlink(missing_ok=True)
    (NODES / "xx01" / "config" / "config.toml").write_text(CFG)
    SAN.write_text(san)
    API.update(wss=wss, after_restart=after_restart)
    work = TMP / "work"
    work.mkdir(exist_ok=True)
    params = {"state_file": str(TMP / "state.json"), "log_file": str(TMP / "log.txt"),
              "work_dir": str(work), "hostname": H, "email": "ops@example.org", "https_port": 8443,
              "agent_port": 8484, "webroot": str(TMP / "www"), "steps": ["announce"], "scripts": {},
              "node_cfg": None, "ip_cert": str(TMP / "nym-ip.crt"),
              "announce_ips": list(ips), "nym_id": "xx01", "nym_bin": str(NYMBIN),
              "nym_cfg": str(NODES / "xx01" / "config" / "config.toml"), "nym_service": "nym-node.service",
              "node_api": f"http://127.0.0.1:{srv.server_address[1]}/api/v1",
              "path": f"{FAKEBIN}:/usr/bin:/bin", "announce_wait": 3}
    runner = TMP / "runner.py"
    runner.write_text(agent.render_bridge_runner(params))
    subprocess.run([sys.executable, str(runner)], timeout=120,
                   env=dict(os.environ, PATH=f"{FAKEBIN}:{os.environ.get('PATH', '')}"))
    calls = CALLS.read_text() if CALLS.exists() else ""
    return json.loads((TMP / "state.json").read_text()), calls, \
        (NODES / "xx01" / "config" / "config.toml").read_text()


BOTH = "IP Address:192.0.2.10, IP Address:2001:DB8:0:0:0:0:0:1"
st, calls, cfg = announce_run(BOTH)
check("announce: --id, the same two addresses, one restart, done",
      st["phase"] == "done" and "nym-node run --id xx01 -w --init-only --public-ips 192.0.2.10,2001:db8::1 "
      "--announce-wss-port 9001" in calls and calls.count("systemctl restart nym-node.service") == 1
      and "announce_wss_port = 9001" in cfg and st["backups"].get("nym_config"))
st, calls, cfg = announce_run("IP Address:192.0.2.10")
check("announce: certificate without the IPv6 address -> failed, nym-node untouched",
      st["phase"] == "failed" and "2001:db8::1" in st["error"] and "nym-node" not in calls and cfg == CFG)
st, calls, cfg = announce_run(BOTH, after_restart=None)
check("announce: node does not come back announcing -> config restored, restarted again",
      st["phase"] == "failed" and cfg == CFG
      and calls.count("systemctl restart nym-node.service") == 2 and "restored" in st["error"])
st, calls, cfg = announce_run(BOTH, wss=9001)
check("announce: already announced -> no init, no restart",
      st["phase"] == "done" and calls == "" and any("already announces" in n for n in st["notes"]))
# 2026-12-18: string sort put "2001:…" before "203.…"/"46.…"; WSS already set, only the order is wrong
V4F, V6F = ["203.0.113.10", "2001:db8::1"], ["2001:db8::1", "203.0.113.10"]
API.update(ips=V6F, ips_after=V4F)
st, calls, cfg = announce_run("IP Address:203.0.113.10, IP Address:2001:DB8:0:0:0:0:0:1", wss=9001, ips=V6F)
check("announce: IPv6 announced first -> re-announced with IPv4 first, one restart",
      st["phase"] == "done" and "--public-ips 203.0.113.10,2001:db8::1 " in calls
      and calls.count("systemctl restart nym-node.service") == 1)
API.update(ips=V4F)
st, calls, cfg = announce_run("IP Address:203.0.113.10, IP Address:2001:DB8:0:0:0:0:0:1", wss=9001, ips=V4F)
check("announce: IPv4 already first -> nothing to do", st["phase"] == "done" and calls == "")
_gj = agent._get_json
agent._get_json = lambda url, timeout=4: {"wss_port": 9001} if "websockets" in url else {"data": {"ip_address": V6F}}
check("announcement: the agent reports the announced order, not a sorted one",
      agent.read_announcement()["ips"] == V6F)
agent._get_json = _gj
NAME4 = "IPv4 address announced first"
fc = [next(c for c in agent.tls_expectations({}, {"wss_port": 9001, "ips": i}) if c["name"] == NAME4) for i in (V6F, V4F)]
check("checks: IPv6 first fails a gating check, IPv4 first passes",
      not fc[0]["ok"] and fc[0]["gate"] and fc[1]["ok"])
srv.shutdown()

# nginx rollback: sites-enabled is made of absolute symlinks (BG01, 2026-12-18:
# Python 3.14's default tar filter refused them after the live folders were moved)
import tarfile  # noqa: E402
NG = TMP / "ng"
avail, enabled = NG / "sites-available", NG / "sites-enabled"
avail.mkdir(parents=True)
enabled.mkdir()
(avail / "site-a").write_text("server { listen 80; }\n")
(enabled / "site-a").symlink_to(avail / "site-a")          # absolute target, like nginx does it
work = TMP / "ngwork"
work.mkdir()
tar_path = work / "nginx-backup.tar.gz"
with tarfile.open(tar_path, "w:gz") as t:
    t.add(str(avail))
    t.add(str(enabled))
(avail / "site-a").write_text("broken by the script\n")
(avail / "site-new").write_text("new\n")
ns = {"__name__": "runner_under_test"}
exec(agent.render_bridge_runner(dict(rp, work_dir=str(work), state_file=str(work / "s.json"),
                                     log_file=str(work / "l.txt"),
                                     nginx_dirs=[str(avail), str(enabled)])), ns)
ns["restore_nginx"](str(tar_path))
check("rollback: absolute symlinks restored, old content back, the failed config kept aside",
      os.path.islink(enabled / "site-a") and os.readlink(enabled / "site-a") == str(avail / "site-a")
      and (avail / "site-a").read_text() == "server { listen 80; }\n"
      and not (avail / "site-new").exists()
      and any(p.name.startswith("sites-available.maestro-failed-") for p in NG.iterdir()))
before = sorted(p.name for p in NG.iterdir())
ns["restore_nginx"](str(work / "missing.tar.gz"))
check("rollback: an archive that can't be read leaves the live folders untouched",
      sorted(p.name for p in NG.iterdir()) == before and os.path.islink(enabled / "site-a")
      and "live config left as it is" in (work / "l.txt").read_text())

# P-384 re-issue when certbot's renewal config reuses the key (BG01, 2026-12-18)
LE = TMP / "le"
FB2 = TMP / "fakebin2"
FB2.mkdir()
CERTBOT_LOG = TMP / "certbot.txt"
KEYTYPE = TMP / "keytype.txt"
CB_RC = TMP / "certbot_rc.txt"
(FB2 / "openssl").write_text(f'#!/bin/sh\necho "                ASN1 OID: $(cat {KEYTYPE})"\n')
(FB2 / "certbot").write_text(f'#!/bin/sh\necho "certbot $*" >> {CERTBOT_LOG}\nexit $(cat {CB_RC})\n')
(FB2 / "systemctl").write_text("#!/bin/sh\nexit 0\n")
for f in ("openssl", "certbot", "systemctl"):
    (FB2 / f).chmod(0o755)
(LE / "renewal").mkdir(parents=True)
(LE / "live" / H).mkdir(parents=True)
(LE / "live" / H / "cert.pem").write_text("pem")


def p384_case(reuse, key, rc=0):
    CERTBOT_LOG.unlink(missing_ok=True)
    (LE / "renewal" / f"{H}.conf").write_text(
        f"version = 4.0.0\n[renewalparams]\nkey_type = ecdsa\nreuse_key = {reuse}\n")
    KEYTYPE.write_text(key)
    CB_RC.write_text(str(rc))
    w = TMP / "p384work"
    w.mkdir(exist_ok=True)
    ns = {"__name__": "runner_under_test"}
    exec(agent.render_bridge_runner(dict(rp, hostname=H, work_dir=str(w), state_file=str(w / "s.json"),
                                         log_file=str(w / "l.txt"), le_dir=str(LE),
                                         path=f"{FB2}:/usr/bin:/bin")), ns)
    old_path = os.environ["PATH"]
    os.environ["PATH"] = f"{FB2}:{old_path}"
    err = None
    try:
        ns["prepare_p384"](str(w))
    except ns["StepFailed"] as e:
        err = str(e)
    finally:
        os.environ["PATH"] = old_path
    return (CERTBOT_LOG.read_text() if CERTBOT_LOG.exists() else ""), err


calls, err = p384_case("True", "prime256v1")
check("p384: reuse_key = True + P-256 -> certbot --new-key with the P-384 curve, once",
      err is None and calls.count("certbot ") == 1 and "--new-key" in calls
      and "--elliptic-curve secp384r1" in calls and f"--cert-name {H}" in calls)
calls, err = p384_case("False", "prime256v1")
check("p384: without reuse_key the nginx script's own re-issue is left to do it", calls == "" and err is None)
calls, err = p384_case("True", "secp384r1")
check("p384: an already P-384 certificate is not touched", calls == "" and err is None)
calls, err = p384_case("True", "prime256v1", rc=1)
check("p384: a failing certbot stops the step before the nginx script runs",
      err is not None and "reuse_key" in err and "nothing was changed" in err)

# outside view of the TLS upgrade
def tls_bad(addr, port, servername=None):
    return {"verified": False, "group": "X25519", "sig": "ecdsa_secp256r1_sha256",
            "error": "64 (IP address mismatch)"}


ext = {c["name"]: c for c in br.external_checks(node, 8443, None, _tcp=lambda ip, p: True, _get=get_ok,
                                                _tls=tls_bad, _have_v6=NOV6)}
check("external: no IP certificate, no ML-KEM, P-256 -> gates fail on 8443 and 9001",
      not ext["192.0.2.10:8443 IP address certificate valid"]["ok"]
      and not ext["192.0.2.10:9001 post-quantum key exchange"]["ok"]
      and not ext["192.0.2.10:9001 P-384 certificate"]["ok"]
      and not ext["nym-exit-xx01.example.org:8443 hostname certificate P-384"]["ok"])
check("external: the landing page is fetched by hostname and by IP, following redirects",
      "http://192.0.2.10/ serves the landing page" in ext)
seen = []
ext = br.external_checks(node, 8443, None, _tcp=lambda ip, p: True, _get=get_ok,
                         _tls=lambda a, p, servername=None: seen.append(a) or tls_good(a, p),
                         announced=["192.0.2.10", "2001:db8::1"], _have_v6=NOV6)
check("external: announced IPv6 without an IPv6 route here only warns",
      br.gates_pass(ext) and "2001:db8::1" not in seen
      and any("no IPv6 route" in c["detail"] and not c["gate"] for c in ext))
seen.clear()
br.external_checks(node, 8443, None, _tcp=lambda ip, p: True, _get=get_ok,
                   _tls=lambda a, p, servername=None: seen.append(a) or tls_good(a, p),
                   announced=["192.0.2.10", "2001:db8::1"], _have_v6=lambda: True)
check("external: with IPv6 here the v6 address is checked too", "2001:db8::1" in seen)
redirect_kw = []
br.external_checks(node, 8443, None, _tcp=lambda ip, p: True, _tls=tls_good, _have_v6=NOV6,
                   _get=lambda url, **kw: redirect_kw.append((url, kw)) or R(200, page))
check("external: http checks follow redirects (port 80 -> https://…:8443)",
      all(kw.get("follow_redirects") for url, kw in redirect_kw if url.startswith("http://")))
S_CLIENT = """CONNECTED(00000003)
Peer signature type: ecdsa_secp384r1_sha384
Negotiated TLS1.3 group: X25519MLKEM768
Verify return code: 0 (ok)
"""
pc = br.parse_s_client(S_CLIENT)
check("s_client output parsed", pc == {"verified": True, "group": "X25519MLKEM768",
                                       "sig": "ecdsa_secp384r1_sha384", "error": None})
check("s_client: verify failure carries the reason",
      br.parse_s_client("Verify return code: 64 (IP address mismatch)\n")["error"] == "64 (IP address mismatch)")

# cached upstream copies of an older reviewed version are replaced, not rejected
up_dir = br.HOME / "upstream"
up_dir.mkdir(parents=True, exist_ok=True)
(up_dir / "network-tunnel-manager.sh").write_text("#!/bin/bash\n# old reviewed copy\n")
fetched = []


def fake_fetch(name, path):
    fetched.append(name)
    path.write_text("#!/bin/bash\n# new\n")


try:
    br.load_scripts(["ntm", "announce"], _fetch=fake_fetch)
    stopped = False
except SystemExit as e:
    stopped = "upstream changed" in str(e)
check("upstream: a stale cached copy is fetched again, then still checked against the pin",
      fetched == ["network-tunnel-manager.sh"] and stopped)
check("upstream: announce has no script and is skipped", "announce" not in br.UPSTREAM)
check("rollout: default steps are the TLS upgrade, bridge only on request",
      br.DEFAULT_STEPS == ("nginx", "announce", "ntm"))

# --- 0.12.19: uplinks, NAT, adding IPv6 ------------------------------------------
check("uplink: plain route -> dev",
      agent.parse_route_get_dev("1.1.1.1 via 192.0.2.1 dev eth0 src 192.0.2.10 uid 0\n    cache") == "eth0")
check("uplink: v6 nexthop route (CH01) -> the interface, not the gateway",
      agent.parse_route_get_dev("2606:4700:4700::1111 from :: via fe80::1 dev ens16 proto static "
                                "src 2001:db8::5 metric 1024 pref medium") == "ens16")
check("uplink: nothing after dev -> None", agent.parse_route_get_dev("unreachable dev") is None)
NAT_S = "-P POSTROUTING ACCEPT\n-A POSTROUTING -o eth0 -j MASQUERADE\n-A POSTROUTING -o eth0 -j MASQUERADE\n"
check("nat: -S output -> out-interfaces", agent.parse_masq_rules(NAT_S) == ["eth0", "eth0"])
SAVE = ("*filter\n:INPUT DROP [0:0]\n-A POSTROUTING -o bogus -j MASQUERADE\nCOMMIT\n"
        "*nat\n:POSTROUTING ACCEPT [0:0]\n-A POSTROUTING -s 10.0.0.0/8 -j MASQUERADE\n"
        "-A POSTROUTING -o ens16 -j MASQUERADE\nCOMMIT\n")
check("nat: rules file -> only the nat table, no -o = '*'", agent.parse_masq_rules(SAVE) == ["*", "ens16"])
NFT = ('table ip6 nat {\n  chain POSTROUTING { # handle 4\n    type nat hook postrouting priority srcnat;\n'
       '    oifname "ens16" masquerade # handle 5\n'
       '    oifname "ens16" counter packets 0 bytes 0 masquerade # handle 6\n  }\n}\n')
check("nat: nft chain (ES01) -> both rules", agent.parse_masq_nft(NFT) == ["ens16", "ens16"])


def nat(v4=None, v6=None, persist="enabled"):
    base = {"uplink": "eth0", "readable": True, "live": ["eth0"], "boot": ["eth0"], "error": None}
    return {"v4": dict(base, **(v4 or {})), "v6": dict(base, **(v6 or {})), "persist": persist}


IF = {"lo", "eth0", "nymwg", "nymtun0"}
check("nat findings: healthy node -> nothing", agent.nat_findings(nat(), IF) == [])
f = agent.nat_findings(nat(v6={"live": [], "boot": []}), IF)
check("nat findings: IPv6 uplink without MASQUERADE (CH01) -> bad for v6",
      [(i["level"], i["family"]) for i in f] == [("bad", "v6")])
f = agent.nat_findings(nat(v4={"live": ["192.0.2.1"], "boot": ["192.0.2.1"]}), IF)
check("nat findings: MASQUERADE on a gateway IP (NTM v4 nexthop) -> warn + bad",
      {(i["level"], i["family"]) for i in f} == {("warn", "v4"), ("bad", "v4")}
      and any("not an interface" in i["text"] for i in f))
f = agent.nat_findings(nat(v6={"readable": False, "live": ["eth0", "eth0"], "boot": []}), IF)
check("nat findings: unreadable chain via nft (ES01) -> warn unreadable + not in boot rules, no bad",
      not any(i["level"] == "bad" for i in f) and any("cannot read" in i["text"] for i in f)
      and any("not in /etc/iptables/rules.v6" in i["text"] for i in f))
f = agent.nat_findings(nat(v4={"live": ["eth0"] * 4, "boot": ["eth0"] * 4}), IF)
check("nat findings: duplicates are info only", [i["level"] for i in f] == ["info"])
f = agent.nat_findings(nat(v6={"uplink": None, "live": [], "boot": []}), IF)
check("nat findings: no IPv6 uplink -> no IPv6 finding", f == [])
f = agent.nat_findings(nat(v4={"boot": None}, persist="disabled"), IF)
check("nat findings: no rules file and boot loader off -> two warnings",
      sorted(i["level"] for i in f) == ["warn", "warn"])
f = agent.nat_findings(nat(v4={"live": ["eth+"], "boot": ["eth+"]}), IF)
check("nat findings: a wildcard interface is not 'not an interface'",
      not any("not an interface" in i["text"] for i in f))
nc = {c["name"]: c for c in agent.nat_checks(dict(nat(v6={"live": [], "boot": []}),
                                                  issues=agent.nat_findings(nat(v6={"live": [], "boot": []}), IF)))}
check("nat checks: IPv4 gates, missing IPv6 NAT reported without gating",
      nc["IPv4 NAT on the uplink eth0"]["ok"] and nc["IPv4 NAT on the uplink eth0"]["gate"]
      and not nc["IPv6 NAT on the uplink eth0"]["ok"] and not nc["IPv6 NAT on the uplink eth0"]["gate"])

ADDR = """2: eth0    inet6 2a01:4f9:c012:1::1/64 scope global \\       valid_lft forever preferred_lft forever
2: eth0    inet6 2a01:4f9:c012:1:aaaa::5/64 scope global temporary dynamic \\       valid_lft 3000sec preferred_lft 1000sec
2: eth0    inet6 2a01:4f9:c012:1::99/64 scope global deprecated \\       valid_lft forever preferred_lft 0sec
2: eth0    inet6 2001:db8::7/64 scope global \\       valid_lft forever preferred_lft forever
"""
check("ipv6: candidates skip temporary, deprecated and non-global addresses",
      agent.ipv6_candidates(agent.parse_ipv6_addrs(ADDR)) == ["2a01:4f9:c012:1::1"])
check("ipv6: a SLAAC address (dynamic, not temporary) is a candidate",
      agent.ipv6_candidates(agent.parse_ipv6_addrs(
          "2: ens3    inet6 2a02:c206:1::1/64 scope global dynamic mngtmpaddr noprefixroute \\ valid_lft 86000sec")) == ["2a02:c206:1::1"])
SS = ("LISTEN 0 4096 [::]:1789 [::]:*\nLISTEN 0 4096 *:8080 *:*\n"
      "LISTEN 0 4096 0.0.0.0:9000 0.0.0.0:*\n")
check("ipv6: listener gaps -> port bound to IPv4 only", agent.ipv6_listen_gaps(SS) == [9000])
check("ipv6: all on [::] -> no gaps",
      agent.ipv6_listen_gaps(SS.replace("0.0.0.0:9000", "[::]:9000")) == [])

# add_ipv6 in the run params
CFG4 = CFG.replace("    '2001:DB8::1',\n", "")
(NODES / "xx01" / "config" / "config.toml").write_text(CFG4)
EXEC[0] = f"{NYMBIN} run --id xx01"
agent._read_execstart = lambda svc: ("/etc/systemd/system/nym-node.service", "", EXEC[0])
agent.resolve_service = lambda: "nym-node.service"
_plan = agent.ipv6_plan
PLAN = {"uplink": "eth0", "candidates": ["2a01:4f9:c012:1::1"], "listen_gaps": [], "problem": None}
agent.ipv6_plan = lambda: dict(PLAN)
run, err = agent._tls_run_params({"public_ip": "192.0.2.10", "add_ipv6": True}, "xx01", True)
check("add_ipv6: the uplink address joins the announcement and the certificate",
      err is None and run["announce_ips"] == ["192.0.2.10", "2a01:4f9:c012:1::1"]
      and run["public_ipv6"] == "2a01:4f9:c012:1::1" and run["added_ipv6"] == "2a01:4f9:c012:1::1")
run, err = agent._tls_run_params({"public_ip": "192.0.2.10"}, "xx01", True)
check("add_ipv6: without the flag nothing is added", err is None and run["announce_ips"] == ["192.0.2.10"]
      and run["added_ipv6"] is None)
_, err = agent._tls_run_params({"public_ip": "192.0.2.10", "add_ipv6": True}, "xx01", False)
check("add_ipv6: refused without the announce step", "announce step" in (err or ""))
PLAN.update(problem="nym-node does not listen on IPv6 for tcp/9000", listen_gaps=[9000])
_, err = agent._tls_run_params({"public_ip": "192.0.2.10", "add_ipv6": True}, "xx01", True)
check("add_ipv6: refused when nym-node does not listen on IPv6", "listen on IPv6" in (err or ""))
PLAN.update(candidates=["2a01:4f9:c012:1::1", "2a01:4f9:c012:1::2"], listen_gaps=[],
            problem="several global IPv6 addresses")
_, err = agent._tls_run_params({"public_ip": "192.0.2.10", "add_ipv6": True}, "xx01", True)
check("add_ipv6: several candidates and none chosen -> refused", "several" in (err or ""))
run, err = agent._tls_run_params({"public_ip": "192.0.2.10", "add_ipv6": True,
                                  "ipv6": "2a01:4f9:c012:1:0::2"}, "xx01", True)
check("add_ipv6: an explicitly chosen candidate is used (canonical form)",
      err is None and run["added_ipv6"] == "2a01:4f9:c012:1::2")
_, err = agent._tls_run_params({"public_ip": "192.0.2.10", "add_ipv6": True,
                                "ipv6": "2a01:4f9:c012:1::77"}, "xx01", True)
check("add_ipv6: a chosen address that is not on the uplink is refused", "candidates" in (err or ""))
(NODES / "xx01" / "config" / "config.toml").write_text(CFG)
_, err = agent._tls_run_params({"public_ip": "192.0.2.10", "add_ipv6": True}, "xx01", True)
check("add_ipv6: a node that already announces IPv6 is refused", "already announces" in (err or ""))
agent.ipv6_plan = _plan
agent._read_execstart, agent.resolve_service = _orig

# NTM gets the uplinks
_r, _ie = agent._run, agent._iface_exists
agent._iface_exists = lambda name: name in ("lo", "eth0")   # no /sys/class/net on macOS
agent._run = lambda cmd, timeout=6, merge=False, env=None: (
    (0, "1.1.1.1 via 192.0.2.1 dev lo src 192.0.2.10", "") if "-4" in cmd else (2, "", "unreachable"))
os.environ["NETWORK_DEVICE"] = "stale0"
lg = []
env = agent.ntm_env(lg)
check("ntm env: detected uplink set, no v6 route -> left to NTM, stale NETWORK_DEVICE dropped",
      env.get("NETWORK_DEVICE_V4") == "lo" and "NETWORK_DEVICE_V6" not in env
      and "NETWORK_DEVICE" not in env and "IPv4 lo" in lg[0])
del os.environ["NETWORK_DEVICE"]
agent._run, agent._iface_exists = _r, _ie
RT = agent.BRIDGE_RUNNER_TEMPLATE
check("runner: NTM gets NETWORK_DEVICE_V4/V6 from the agent's detection, inherited ones stripped",
      'P.get("uplinks")' in RT and "NETWORK_DEVICE_V6" in RT
      and '"NETWORK_DEVICE", "NETWORK_DEVICE_V4", "NETWORK_DEVICE_V6")}' in RT)
check("agent: NTM in act_upgrade runs with ntm_env", "env=ntm_env(log)" in Path(agent.__file__).read_text())

# outside view of an added IPv6 address
closed6 = br.external_checks(node, 8443, None, _tcp=lambda ip, p: not (":" in ip and p == 1789),
                             _get=get_ok, _tls=tls_good, announced=["192.0.2.10", "2a01:4f9:c012:1::1"],
                             _have_v6=lambda: True)
c = {x["name"]: x for x in closed6}
check("external: IPv6 tcp ports are checked and gate when this machine has IPv6",
      not c["[2a01:4f9:c012:1::1] tcp/1789 reachable"]["ok"] and not br.gates_pass(closed6)
      and c["[2a01:4f9:c012:1::1] tcp/9001 reachable"]["ok"])

# rollout --add-ipv6 per node
class A:
    add_ipv6, ipv6, check, force, https_port = True, None, False, False, 8443
    email, steps = "ops@example.org", ["nginx", "announce"]


_pre, _ex = br.preflight, br.agent_exec
calls = []
br.agent_exec = lambda ctx, n, action, params=None, timeout=40: calls.append((action, params)) or {"ok": False, "error": "stop here"}
ST = {"ok": True, "passed": True, "checks": [], "listeners": [],
      "announcement": {"ips": ["192.0.2.10"]}, "ipv6": dict(PLAN, candidates=["2a01:4f9:c012:1::1"], problem=None)}
br.preflight = lambda ctx, n, port: (dict(ST), None)
r = br.run_node(None, node, A, {})
started = [p for a, p in calls if a == "bridge_upgrade"]
check("rollout add-ipv6: passing checks do not skip the run, params carry the address",
      started and started[0]["add_ipv6"] is True and started[0]["ipv6"] == "2a01:4f9:c012:1::1")
calls.clear()
br.preflight = lambda ctx, n, port: (dict(ST, announcement={"ips": ["192.0.2.10", "2001:db8::1"]}), None)
r = br.run_node(None, node, A, {})
check("rollout add-ipv6: a node that already announces IPv6 is skipped as ok",
      r["ok"] and "already announces" in r["note"] and not calls)
br.preflight = lambda ctx, n, port: (dict(ST, ipv6={"problem": "no IPv6 route", "candidates": []}), None)
r = br.run_node(None, node, A, {})
check("rollout add-ipv6: a node without a usable address is skipped with the reason",
      r["ok"] and "no IPv6 route" in r["note"] and not calls)
A.check = True
br.preflight = lambda ctx, n, port: (dict(ST), None)
r = br.run_node(None, node, A, {})
check("rollout add-ipv6 --check: shows the address, starts nothing", r["note"] == "would add 2a01:4f9:c012:1::1" and not calls)
br.preflight, br.agent_exec = _pre, _ex

print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)

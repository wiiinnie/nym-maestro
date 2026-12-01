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
check("rollout: version gate", br.version_tuple("0.12.12") < br.MIN_AGENT <= br.version_tuple("0.12.13")
      and br.version_tuple(None) < br.MIN_AGENT)
check("rollout: version gate matches the agent", br.version_tuple(agent.AGENT_VERSION) >= br.MIN_AGENT)

# 6. rollout script: outside view
node = {"ip": "192.0.2.10", "hostname": "nym-exit-xx01.example.org", "name": "XX01"}
page = b"<html>landing</html>"


class R:
    def __init__(self, code, content=b""):
        self.status_code, self.content = code, content


def get_ok(url, **kw):
    return R(200, page) if url.startswith("http://") else R(404)


ext = br.external_checks(node, 8443, hashlib.sha256(page).hexdigest(),
                         _tcp=lambda ip, p: p != 2222, _get=get_ok)
check("external: all gates pass, closed 2222 only warns",
      br.gates_pass(ext) and any(not c["ok"] and not c["gate"] and "2222" in c["name"] for c in ext))
ext = br.external_checks(node, 8443, "f" * 64, _tcp=lambda ip, p: True, _get=get_ok)
check("external: a replaced landing page fails", not br.gates_pass(ext))
ext = br.external_checks(node, 8443, None, _tcp=lambda ip, p: p not in (443, 8443), _get=get_ok)
closed = [c for c in ext if not c["ok"] and c["gate"]]
check("external: provider-blocked 443/8443 fail with a firewall hint",
      len(closed) == 2 and all("provider firewall" in c["detail"] for c in closed))


def get_tls_fail(url, **kw):
    if url.startswith("https://"):
        raise OSError("certificate verify failed")
    return R(200, page)


ext = br.external_checks(node, 8443, None, _tcp=lambda ip, p: True, _get=get_tls_fail)
check("external: a bad certificate on 8443 fails", not br.gates_pass(ext))

print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)

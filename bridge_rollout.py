#!/usr/bin/env python3
"""Roll Nym's "Bridges Upgrade & Implementation Guide" over the fleet, via maestro.

Per node, strictly one after the other:
  1. nginx     HTTPS (landing page / API) on 8443, hostname certificate P-384,
               IP address certificate (lego) for the addresses the node announces
  2. bridge    upgrade nym-bridge (TLS on 443, SSH on 2222 next to 4443/4422)
  3. announce  nym-node announces wss://<ip>:9001 (maestro's own step: real --id,
               unchanged addresses, only with a covering IP certificate; restarts nym-node)
  4. ntm       network-tunnel-manager.sh configure_network_firewall
  5. validate on the node (ss/systemd/nginx/firewall/certificates) AND from this
     machine (TCP connects, landing page over http incl. redirects, certificates
     and post-quantum key exchange on 8443/9001)

Default steps: nginx,announce,ntm (the TLS upgrade, Dec 2026). The bridge step
only when a new nym-bridge is due: --steps nginx,bridge,announce,ntm.

Nothing is run over SSH: the steps go through the maestro agent's mTLS channel
(agent >= 0.12.17, actions bridge_status / bridge_upgrade / bridge_upgrade_status).
The node list comes from the running orchestrator (GET /api/nodes).

The three upstream scripts are downloaded ONCE here, checked against the sha256
of the versions that were reviewed, and shipped to every node — the nodes never
fetch them themselves, so all nodes run identical bytes.

  .venv/bin/python bridge_rollout.py --check --all            # read-only status
  .venv/bin/python bridge_rollout.py --email you@example.org --nodes DE01
  .venv/bin/python bridge_rollout.py --email you@example.org --all

  .venv/bin/python bridge_rollout.py --check --add-ipv6 --all  # which IPv6 each node would add
  .venv/bin/python bridge_rollout.py --email you@example.org --add-ipv6 --nodes DE01

--add-ipv6 (agent >= 0.12.19, default steps nginx,announce): a node that announces
only its IPv4 address also announces the stable global IPv6 address of its IPv6
uplink. The IP certificate must cover it first (Let's Encrypt reaches tcp/80 over
IPv6, else the nginx step fails and is rolled back) and nym-node must listen on
IPv6; nodes that already announce IPv6, or have no usable address, are skipped.
nym-node restarts on every node that changes.

Stops at the first node that fails (use --continue-on-error to keep going).
"""
import argparse
import hashlib
import json
import os
import re
import socket
import ssl
import sys
import time
from pathlib import Path

import httpx

UPSTREAM_BASE = "https://raw.githubusercontent.com/nymtech/nym/develop/scripts/nym-node-setup/"
# sha256 of the reviewed upstream versions. A different hash means upstream
# changed: read the diff, then pass --accept-upstream-change.
#   nginx  2026-12-18, TLS upgrade (lego IP certificate, P-384, ML-KEM, WSS announce;
#          the announce is disabled by the runner, see agent.py)
#   bridge 2026-12-01 (the 2026-12-18 version only changes how releases are found)
#   ntm    2026-12-18 (iptables-persistent check, boot loader enabled, NIP-16 port 4242)
UPSTREAM = {
    "nginx": ("setup-nginx-proxy-wss.sh",
              "08f7f36806f403cc8a9a226050d6155f3757bb3e616b1bf8b737a3ef6b958932"),
    "bridge": ("quic_bridge_deployment.sh",
               "6619bedc140d16bded232c4cd84184a63b4f492f36892e5279303f66170c9fac"),
    "ntm": ("network-tunnel-manager.sh",
            "a2ff91264d279b1d37ec77c27308433ed47616516b83ec99a6d046eb697a1d4a"),
}
STEPS = ("nginx", "bridge", "announce", "ntm")
DEFAULT_STEPS = ("nginx", "announce", "ntm")
# 0.12.17: the runner stops the TLS-upgrade nginx script from announcing on a
# default-nym-node, and runs the announce step itself. Older agents must not
# run the new nginx script.
# 0.12.18: the announce step needs no script, and a failed nginx step is rolled
# back safely (0.12.17 moved the live sites-* folders aside, then could not unpack
# the backup's absolute symlinks under Python 3.14 — BG01, 2026-12-18)
MIN_AGENT = (0, 12, 18)
# 0.12.20: announces the IPv4 address first; 0.12.17-0.12.19 sorted the addresses
# as strings and put IPv6 first on 8 nodes, which broke their mixnet reachability
MIN_AGENT_ANNOUNCE = (0, 12, 20)
# 0.12.19: add_ipv6 (and bridge_status reports ipv6 / nat)
MIN_AGENT_IPV6 = MIN_AGENT_ANNOUNCE
IPV6_STEPS = ("nginx", "announce")
# nym-node ports a client needs on an announced IPv6 address, plus nginx 80/9001
IPV6_TCP_PORTS = (80, 9001, 8080, 1789, 9000)
WSS_PORT = 9001
HOME = Path(os.environ.get("MAESTRO_BRIDGE_DIR") or (Path.home() / ".nym-maestro" / "bridge"))
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,}$")

POLL_S = 5
LOST_CONTACT_S = 360        # NTM rewrites the firewall; short silences are expected
NODE_TIMEOUT_S = 45 * 60

C = {"g": "\033[32m", "r": "\033[31m", "y": "\033[33m", "c": "\033[36m", "b": "\033[1m", "0": "\033[0m"}
if not sys.stdout.isatty():
    C = {k: "" for k in C}


def say(msg=""):
    print(msg, flush=True)


def mark(ok, gate=True):
    if ok:
        return f"{C['g']}✓{C['0']}"
    return f"{C['r']}✗{C['0']}" if gate else f"{C['y']}!{C['0']}"


def version_tuple(v):
    try:
        return tuple(int(x) for x in (v or "").split(".")[:3])
    except ValueError:
        return (0,)


# --- upstream scripts ----------------------------------------------------------
def verify_script(step, content, accept_change=False):
    """-> (sha256, changed). Raises SystemExit on an unreviewed version."""
    name, pinned = UPSTREAM[step]
    sha = hashlib.sha256(content.encode("utf-8")).hexdigest()
    if sha != pinned and not accept_change:
        raise SystemExit(
            f"{name}: upstream changed since it was reviewed.\n"
            f"  reviewed: {pinned}\n  now:      {sha}\n"
            f"Read the new version ({HOME / 'upstream' / name}), then re-run with "
            f"--accept-upstream-change.")
    return sha, sha != pinned


def _download(name, path):
    r = httpx.get(UPSTREAM_BASE + name, timeout=30, follow_redirects=True)
    r.raise_for_status()
    path.write_text(r.text, encoding="utf-8")


def load_scripts(steps, accept_change=False, refresh=False, _fetch=_download):
    d = HOME / "upstream"
    d.mkdir(parents=True, exist_ok=True)
    out = {}
    for step in steps:
        if step not in UPSTREAM:
            continue                      # announce: maestro's own step, no script
        name, pinned = UPSTREAM[step]
        path = d / name
        if refresh or not path.exists():
            _fetch(name, path)
        elif hashlib.sha256(path.read_bytes()).hexdigest() != pinned:
            # a cached copy of an older reviewed version: the pin moved on
            _fetch(name, path)
        content = path.read_text(encoding="utf-8")
        sha, changed = verify_script(step, content, accept_change)
        out[step] = {"content": content, "sha256": sha}
        say(f"  {name:28} {sha[:16]}…  " +
            (f"{C['y']}CHANGED upstream, accepted{C['0']}" if changed else "reviewed version"))
    return out


# --- maestro / agent access ----------------------------------------------------
def mtls_context():
    d = Path(os.environ.get("MAESTRO_PKI") or (Path.home() / ".nym-maestro" / "pki"))
    ctx = ssl.create_default_context(cafile=str(d / "ca.crt"))
    ctx.load_cert_chain(certfile=str(d / "orchestrator.crt"), keyfile=str(d / "orchestrator.key"))
    return ctx


def fetch_nodes(maestro):
    headers = {}
    if os.environ.get("MAESTRO_API_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["MAESTRO_API_TOKEN"]
    try:
        r = httpx.get(maestro.rstrip("/") + "/api/nodes", timeout=60, headers=headers)
        r.raise_for_status()
    except Exception as e:
        raise SystemExit(f"cannot read the node list from maestro at {maestro}: {e}\n"
                         f"Is the orchestrator running (./run.sh)?")
    return [n for n in r.json() if n.get("enabled")]


class AgentError(Exception):
    pass


class Unreachable(AgentError):
    pass


def agent_exec(ctx, node, action, params=None, timeout=40):
    url = f"https://{node['ip']}:{node['agent_port']}/v1/exec"
    try:
        with httpx.Client(verify=ctx, timeout=timeout) as c:
            r = c.post(url, json={"action": action, "params": params or {}})
    except Exception as e:
        raise Unreachable(f"{type(e).__name__}: {e}")
    try:
        body = r.json()
    except Exception:
        body = {}
    if r.status_code != 200:
        msg = (body or {}).get("error") or f"HTTP {r.status_code}"
        if "unknown action" in msg:
            msg = "agent too old for the bridge actions — Update agent first"
        raise AgentError(msg)
    return body


# --- validation from this machine ----------------------------------------------
def tcp_open(ip, port, timeout=6):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def tls_probe(addr, port, servername=None, timeout=15):
    """One TLS handshake with the openssl CLI (Python's ssl cannot report the
    negotiated key-exchange group). Without servername: no SNI and the certificate
    is verified for the IP address — what a Nym client connecting to an IP sees.
    -> {verified, group, sig, error} or None when openssl is not installed."""
    import shutil
    import subprocess
    if not shutil.which("openssl"):
        return None
    target = f"[{addr}]:{port}" if ":" in addr else f"{addr}:{port}"
    argv = ["openssl", "s_client", "-connect", target]
    argv += (["-servername", servername, "-verify_hostname", servername] if servername
             else ["-noservername", "-verify_ip", addr])
    try:
        out = subprocess.run(argv, input=b"", capture_output=True, timeout=timeout).stdout.decode(
            "utf-8", "replace")
    except Exception as e:
        return {"verified": False, "group": None, "sig": None, "error": f"{type(e).__name__}: {e}"}
    return parse_s_client(out)


def parse_s_client(out):
    def grab(pat):
        m = re.search(pat, out or "")
        return m.group(1).strip() if m else None
    code = grab(r"Verify return code: (\d+)")
    return {"verified": code == "0", "group": grab(r"Negotiated TLS1\.3 group: (\S+)"),
            "sig": grab(r"Peer signature type: (\S+)"),
            "error": None if code == "0" else (grab(r"Verify return code: (.*)") or "no TLS handshake")}


def have_ipv6():
    """Does this machine have an IPv6 route at all? (UDP connect sends nothing.)"""
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
            s.connect(("2001:4860:4860::8888", 53))
        return True
    except OSError:
        return False


def external_checks(node, https_port, landing_sha=None, _tcp=tcp_open, _get=None,
                    _tls=tls_probe, announced=None, _have_v6=have_ipv6):
    """What the node looks like from outside — the only view that includes the
    provider firewall. `announced` = addresses nym-node announces (from
    bridge_status); an IPv6 one is checked when this machine has IPv6.
    Returns a list of {name, ok, gate, detail}."""
    ip, host = node["ip"], node["hostname"]
    checks = []

    def add(name, ok, detail="", gate=True):
        checks.append({"name": name, "ok": bool(ok), "gate": gate, "detail": "" if ok else detail})

    for port, what, gate in ((80, "landing page (http)", True), (443, "bridge TLS", True),
                             (https_port, "HTTPS", True), (4443, "bridge TLS (old port)", True),
                             (4422, "bridge SSH (old port)", True), (2222, "bridge SSH", False),
                             (WSS_PORT, "WSS", True), (8080, "nym-node API", True)):
        ok = _tcp(ip, port)
        add(f"tcp/{port} reachable ({what})", ok,
            "closed from here — node firewall or provider firewall/security group", gate)

    get = _get or (lambda url, **kw: httpx.get(url, timeout=15, **kw))
    try:
        resolved = socket.gethostbyname(host)
        add(f"{host} resolves to the node", resolved == ip, f"resolves to {resolved}, node is {ip}",
            gate=False)
    except OSError as e:
        add(f"{host} resolves", False, str(e), gate=False)
    # port 80 redirects to https://…:8443 once a site has its certificate; the page
    # behind the redirect (nym-node serves it from the same web root) is what counts
    for url in (f"http://{host}/", f"http://{ip}/"):
        name = f"{url} serves the landing page"
        try:
            r = get(url, follow_redirects=True)
            ok, detail = r.status_code == 200, f"HTTP {r.status_code}"
            if ok and landing_sha:
                ok = hashlib.sha256(r.content).hexdigest() == landing_sha
                detail = "served page differs from the page on the node"
            add(name, ok, detail)
        except Exception as e:
            add(name, False, f"{type(e).__name__}: {e}")
    try:
        r = get(f"https://{host}:{https_port}/")
        add(f"https://{host}:{https_port}/ answers with a valid certificate",
            r.status_code < 500, f"HTTP {r.status_code}")
    except Exception as e:
        add(f"https://{host}:{https_port}/ answers with a valid certificate", False,
            f"{type(e).__name__}: {e}")

    addrs = [ip]
    v6 = [a for a in (announced or []) if ":" in a]
    if v6:
        if _have_v6():
            addrs += v6[:1]
        else:
            add(f"IPv6 {v6[0]} checked from here", False,
                "this machine has no IPv6 route — not checked from outside", gate=False)
    for addr in addrs[1:]:
        for port in IPV6_TCP_PORTS:
            add(f"[{addr}] tcp/{port} reachable", _tcp(addr, port),
                "closed over IPv6 from here — node or provider firewall, or nym-node bound to IPv4")
    for addr in addrs:
        for port in (https_port, WSS_PORT):
            p = _tls(addr, port)
            label = f"{addr}:{port}" if ":" not in addr else f"[{addr}]:{port}"
            if p is None:
                add(f"{label} TLS checked", False, "openssl not installed here", gate=False)
                continue
            add(f"{label} IP address certificate valid", p["verified"], p.get("error") or "")
            add(f"{label} post-quantum key exchange", "MLKEM" in (p.get("group") or ""),
                f"negotiated {p.get('group') or 'nothing'}")
            add(f"{label} P-384 certificate", "secp384r1" in (p.get("sig") or ""),
                f"signature {p.get('sig') or 'unknown'}")
    p = _tls(ip, https_port, servername=host)
    if p is not None:
        add(f"{host}:{https_port} hostname certificate valid", p["verified"], p.get("error") or "")
        add(f"{host}:{https_port} hostname certificate P-384", "secp384r1" in (p.get("sig") or ""),
            f"signature {p.get('sig') or 'unknown'} — the nginx step re-issues it once")
    return checks


def print_checks(title, checks):
    say(f"  {C['b']}{title}{C['0']}")
    for c in checks:
        d = f"  — {c['detail']}" if c.get("detail") and not c["ok"] else ""
        say(f"    {mark(c['ok'], c.get('gate', True))} {c['name']}{d}")


def gates_pass(checks):
    return all(c["ok"] for c in checks if c.get("gate", True))


# --- per node ------------------------------------------------------------------
def preflight(ctx, node, https_port):
    """-> (status dict | None, problem str | None)."""
    if not node.get("hostname"):
        return None, "no hostname in the maestro registry"
    try:
        st = agent_exec(ctx, node, "bridge_status",
                        {"https_port": https_port, "hostname": node["hostname"]})
    except AgentError as e:
        return None, str(e)
    if not st.get("ok"):
        return None, st.get("error") or "bridge_status failed"
    if st.get("agent_port") == https_port:
        return st, f"the maestro agent itself still listens on {https_port} — move the agent port first"
    if st.get("running"):
        return st, "a bridge upgrade is already running on this node"
    if (st.get("nym") or {}).get("wireguard") is not True:
        return st, "not a WireGuard gateway (the guide applies to WireGuard gateways only)"
    return st, None


def wait_for_run(ctx, node):
    """Poll until the runner finished. -> final bridge_upgrade_status dict."""
    start = time.monotonic()
    last_ok = time.monotonic()
    seen_phase, seen_notes = None, 0
    while True:
        if time.monotonic() - start > NODE_TIMEOUT_S:
            raise AgentError(f"still not finished after {NODE_TIMEOUT_S // 60} min")
        time.sleep(POLL_S)
        try:
            r = agent_exec(ctx, node, "bridge_upgrade_status", timeout=30)
        except Unreachable as e:
            silent = int(time.monotonic() - last_ok)
            if silent > LOST_CONTACT_S:
                raise AgentError(
                    f"lost contact with the agent for {silent}s ({e}). The run continues on the "
                    f"node on its own — log: /etc/nym-maestro-agent/bridge/upgrade.log. If the "
                    f"agent stays unreachable, check that tcp/{node['agent_port']} is still "
                    f"allowed in the node firewall.")
            say(f"    … agent not answering ({silent}s) — expected briefly while the firewall is rebuilt")
            continue
        last_ok = time.monotonic()
        st = r.get("state") or {}
        if st.get("phase") != seen_phase:
            seen_phase = st.get("phase")
            say(f"    {C['c']}→ {seen_phase}{C['0']}  (+{int(time.monotonic() - start)}s)")
        for n in (st.get("notes") or [])[seen_notes:]:
            say(f"    {C['y']}note:{C['0']} {n}")
        seen_notes = len(st.get("notes") or [])
        if st.get("finished_at") or r.get("dead"):
            return r


def run_node(ctx, node, args, scripts):
    name = node["name"]
    res = {"name": name, "ip": node["ip"], "hostname": node.get("hostname"), "ok": False}
    say(f"\n{C['b']}=== {name}  {node['ip']}  {node.get('hostname') or ''} ==={C['0']}")

    st, problem = preflight(ctx, node, args.https_port)
    if st:
        say(f"  nym-bridge {st.get('bridge_version') or 'not installed'} · listening: "
            + (", ".join(st.get("listeners") or []) or "nothing from nginx/nym-bridge"))
    foreign = (st or {}).get("nginx_foreign_443") or []
    if foreign:
        # a vhost the nginx script does not replace keeps nginx on 443 — the bridge
        # then never takes it. Say which file, and do not start a run that cannot pass.
        say(f"  {mark(False)} nginx also listens on 443 from a file the Nym script does not manage:")
        for f in foreign:
            say(f"      {f}")
        say("    Remove/disable it on the node (e.g. `rm <file> && nginx -t && systemctl reload nginx`),")
        say("    then re-run. The bridge only takes 443 once nginx has left it.")
        if not args.check and not problem:
            problem = "foreign nginx vhost on 443: " + ", ".join(foreign)
    if problem:
        res["error"] = problem
        say(f"  {mark(False)} {problem}")
        return res

    landing_sha = (st.get("state") or {}).get("landing_sha_before")
    add_v6 = None
    if args.add_ipv6:
        have = [a for a in (st.get("announcement") or {}).get("ips") or [] if ":" in a]
        plan = st.get("ipv6") or {}
        if have:
            say(f"  already announces IPv6 {have[0]} — nothing to add")
            res.update(ok=True, note=f"already announces {have[0]}")
            return res
        if args.ipv6:
            add_v6 = args.ipv6
        elif plan.get("problem"):
            say(f"  {C['y']}! not adding IPv6: {plan['problem']}{C['0']}")
            res.update(ok=True, note="IPv6 skipped: " + plan["problem"])
            return res
        else:
            add_v6 = plan["candidates"][0]
        say(f"  IPv6 to add: {add_v6} (uplink {plan.get('uplink')})")
        if args.check:
            res.update(ok=True, note=f"would add {add_v6}")
            return res
    if args.check or (st.get("passed") and not args.force and not add_v6):
        if not args.check:
            say("  node-side checks already pass — skipping the steps (use --force to re-run them)")
            res["skipped_steps"] = True
        final_checks = st["checks"]
    else:
        params = {"hostname": node["hostname"], "email": args.email,
                  "https_port": args.https_port, "steps": args.steps,
                  "node_id": node.get("node_id"), "public_ip": node["ip"],
                  "scripts": {s: scripts[s] for s in args.steps if s in scripts}}
        if add_v6:
            params.update(add_ipv6=True, ipv6=add_v6)
        try:
            started = agent_exec(ctx, node, "bridge_upgrade", params, timeout=90)
        except AgentError as e:
            res["error"] = f"could not start: {e}"
            say(f"  {mark(False)} {res['error']}")
            return res
        if not started.get("ok"):
            res["error"] = f"could not start: {started.get('error')}"
            say(f"  {mark(False)} {res['error']}")
            return res
        say(f"  started ({', '.join(started.get('steps') or [])}), nym-node config: "
            f"{started.get('node_cfg') or 'n/a'}"
            + (f", announces {', '.join(started['announce_ips'])} (--id {started.get('nym_id')})"
               if started.get("announce_ips") else ""))
        try:
            final = wait_for_run(ctx, node)
        except AgentError as e:
            res["error"] = str(e)
            say(f"  {mark(False)} {res['error']}")
            return res
        state = final.get("state") or {}
        res["state"] = state
        if final.get("dead") or state.get("phase") != "done":
            res["error"] = state.get("error") or "the runner died without finishing"
            say(f"  {mark(False)} {C['r']}{res['error']}{C['0']}")
            if state.get("backups"):
                say(f"  backups on the node: {json.dumps(state['backups'])}")
            say("  --- last log lines ---")
            for line in (final.get("log_tail") or "").splitlines()[-25:]:
                say("  | " + line)
            return res
        landing_sha = state.get("landing_sha_before") or landing_sha
        final_checks = final.get("checks") or []
        res["bridge_version"] = final.get("bridge_version")

    # the page may have been (re)deployed by maestro since the run: compare the
    # outside view with what is on disk NOW, and don't let a stale pre-run hash
    # (agents < 0.12.14) flag a maestro-built page as damage
    try:
        ls = agent_exec(ctx, node, "landing_status", {"hostname": node["hostname"]})
        if ls.get("sha256"):
            landing_sha = ls["sha256"]
        if ls.get("version"):
            for c in final_checks:
                if c["name"].startswith("landing page") and not c["ok"]:
                    c.update(ok=True, detail="")
        else:
            say(f"  {C['y']}! the page on this node is not a maestro build — "
                f"deploy it via Landing page → Deploy{C['0']}")
    except AgentError:
        pass
    print_checks("on the node", final_checks)
    announced = None
    try:
        announced = (agent_exec(ctx, node, "bridge_status", {"https_port": args.https_port,
                                                             "hostname": node["hostname"]})
                     .get("announcement") or {}).get("ips")
    except AgentError:
        pass
    ext = external_checks(node, args.https_port, landing_sha, announced=announced)
    print_checks("from this machine", ext)
    res["checks"], res["external"] = final_checks, ext
    res["ok"] = gates_pass(final_checks) and gates_pass(ext)
    if res["ok"]:
        say(f"  {C['g']}{name}: OK{C['0']}")
    else:
        res["error"] = "validation failed"
        if gates_pass(final_checks):
            say(f"  {C['y']}{name}: fine on the node, but not from outside → open tcp/443, "
                f"tcp/2222 and tcp/{args.https_port} in the provider firewall, then re-run "
                f"with --check{C['0']}")
        else:
            say(f"  {C['r']}{name}: validation failed{C['0']}")
    return res


def pick_nodes(nodes, args):
    if args.all:
        return nodes
    by_name = {n["name"].lower(): n for n in nodes}
    picked, missing = [], []
    for name in [x.strip() for x in args.nodes.split(",") if x.strip()]:
        (picked.append(by_name[name.lower()]) if name.lower() in by_name else missing.append(name))
    if missing:
        raise SystemExit("unknown / disabled node(s): " + ", ".join(missing))
    return picked


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--nodes", help="comma-separated node names, e.g. AT01,BE01")
    g.add_argument("--all", action="store_true", help="every enabled node, in name order")
    ap.add_argument("--check", action="store_true", help="read-only: validate, change nothing")
    ap.add_argument("--email", default=os.environ.get("MAESTRO_ACME_EMAIL", ""),
                    help="contact address for certbot (or env MAESTRO_ACME_EMAIL)")
    ap.add_argument("--add-ipv6", action="store_true",
                    help="also announce the node's IPv6 address (default steps then: "
                         + ",".join(IPV6_STEPS) + ")")
    ap.add_argument("--ipv6", help="with --add-ipv6 and exactly one node: the address to add, "
                                   "when the uplink has several")
    ap.add_argument("--steps", default=None,
                    help="subset of " + ",".join(STEPS) + " (default: " + ",".join(DEFAULT_STEPS)
                         + "; always run in that order)")
    ap.add_argument("--https-port", type=int, default=8443)
    ap.add_argument("--force", action="store_true", help="run the steps even if the checks already pass")
    ap.add_argument("--continue-on-error", action="store_true")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    ap.add_argument("--refresh-upstream", action="store_true", help="re-download the upstream scripts")
    ap.add_argument("--accept-upstream-change", action="store_true")
    ap.add_argument("--maestro", default=os.environ.get("MAESTRO_URL", "http://127.0.0.1:7766"))
    args = ap.parse_args(argv)

    if args.steps is None:
        args.steps = ",".join(IPV6_STEPS if args.add_ipv6 else DEFAULT_STEPS)
    args.steps = [s for s in STEPS if s in {x.strip() for x in args.steps.split(",")}]
    if not args.steps:
        raise SystemExit("--steps: nothing left (choose from " + ",".join(STEPS) + ")")
    if args.add_ipv6 and not {"nginx", "announce"} <= set(args.steps):
        raise SystemExit("--add-ipv6 needs the nginx and announce steps (the certificate first)")
    if args.ipv6 and not args.add_ipv6:
        raise SystemExit("--ipv6 only together with --add-ipv6")
    if not args.check and not EMAIL_RE.match(args.email or ""):
        raise SystemExit("--email is required for a real run (certbot contact address)")

    nodes = pick_nodes(fetch_nodes(args.maestro), args)
    ctx = mtls_context()
    if args.ipv6 and len(nodes) != 1:
        raise SystemExit("--ipv6 names one address, so it needs exactly one node (--nodes XX01)")
    need = MIN_AGENT_ANNOUNCE if "announce" in args.steps and not args.check else MIN_AGENT
    if args.add_ipv6:
        need = MIN_AGENT_IPV6
    old = [n["name"] for n in nodes
           if version_tuple((n.get("status") or {}).get("agent_version")) < need]
    if old:
        hint = ""
        raise SystemExit("these nodes need Update agent (>= %s) first%s: %s"
                         % (".".join(map(str, need)), hint, ", ".join(old)))

    scripts = {}
    if not args.check:
        say("upstream scripts:")
        scripts = load_scripts(args.steps, args.accept_upstream_change, args.refresh_upstream)
        say(f"\nAbout to run [{', '.join(args.steps)}] with HTTPS on {args.https_port} on "
            f"{len(nodes)} node(s), one after the other:\n  " + ", ".join(n["name"] for n in nodes))
        say("Each node's nginx restarts" + (", nym-bridge restarts" if "bridge" in args.steps else "")
            + (", and nym-node restarts on every node that gets an IPv6 address added "
               "(can take minutes on a busy gateway)" if args.add_ipv6 else
               ", and nym-node restarts only where the announce step has to change the WSS "
               "announcement (can take minutes on a busy gateway)"
               if "announce" in args.steps else "; nym-node is not restarted") + ".")
        if not args.yes and input("Type 'yes' to start: ").strip().lower() != "yes":
            raise SystemExit("aborted")

    results = []
    for node in nodes:
        r = run_node(ctx, node, args, scripts)
        results.append(r)
        if not r["ok"] and not args.check and not args.continue_on_error:
            say(f"\n{C['r']}Stopping at {node['name']}.{C['0']} Fix it, then re-run "
                f"(finished nodes are detected and skipped).")
            break

    say(f"\n{C['b']}Summary{C['0']}")
    for r in results:
        say(f"  {mark(r['ok'])} {r['name']:6} " + ((r.get("note") or "ok") if r["ok"]
                                                   else r.get("error", "failed")))
    todo = [n["name"] for n in nodes[len(results):]]
    if todo:
        say("  not attempted: " + ", ".join(todo))
    HOME.mkdir(parents=True, exist_ok=True)
    report = HOME / f"{'check' if args.check else 'rollout'}-{time.strftime('%Y%m%d_%H%M%S')}.json"
    report.write_text(json.dumps(results, indent=1))
    say(f"report: {report}")
    return 0 if results and all(r["ok"] for r in results) and not todo else 1


if __name__ == "__main__":
    sys.exit(main())

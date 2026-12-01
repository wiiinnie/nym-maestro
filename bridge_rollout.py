#!/usr/bin/env python3
"""Roll Nym's "Bridges Upgrade & Implementation Guide" over the fleet, via maestro.

Per node, strictly one after the other:
  1. nginx   move HTTPS (landing page / API) from 443 to 8443
  2. bridge  upgrade nym-bridge (TLS on 443, SSH on 2222 next to 4443/4422)
  3. ntm     network-tunnel-manager.sh configure_network_firewall
  4. validate on the node (ss/systemd/nginx/firewall) AND from this machine
             (TCP connects, landing page over http, HTTPS on 8443)

Nothing is run over SSH: the steps go through the maestro agent's mTLS channel
(agent >= 0.12.13, actions bridge_status / bridge_upgrade / bridge_upgrade_status).
The node list comes from the running orchestrator (GET /api/nodes).

The three upstream scripts are downloaded ONCE here, checked against the sha256
of the versions that were reviewed, and shipped to every node — the nodes never
fetch them themselves, so all nodes run identical bytes.

  .venv/bin/python bridge_rollout.py --check --all            # read-only status
  .venv/bin/python bridge_rollout.py --email you@example.org --nodes AT01
  .venv/bin/python bridge_rollout.py --email you@example.org --all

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
# sha256 of the upstream versions reviewed on 2026-12-01. A different hash means
# upstream changed: read the diff, then pass --accept-upstream-change.
UPSTREAM = {
    "nginx": ("setup-nginx-proxy-wss.sh",
              "036b5196a731af61d98fe40a4fad0ae743f6cad86106ef47feafa54f4dfd730f"),
    "bridge": ("quic_bridge_deployment.sh",
               "6619bedc140d16bded232c4cd84184a63b4f492f36892e5279303f66170c9fac"),
    "ntm": ("network-tunnel-manager.sh",
            "e2b5be23cc217dc6912df202157cd3d47261a10d5d371b1694da9c3a48d17eda"),
}
STEPS = ("nginx", "bridge", "ntm")
MIN_AGENT = (0, 12, 13)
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


def load_scripts(steps, accept_change=False, refresh=False):
    d = HOME / "upstream"
    d.mkdir(parents=True, exist_ok=True)
    out = {}
    for step in steps:
        name, _ = UPSTREAM[step]
        path = d / name
        if refresh or not path.exists():
            r = httpx.get(UPSTREAM_BASE + name, timeout=30, follow_redirects=True)
            r.raise_for_status()
            path.write_text(r.text, encoding="utf-8")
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
            msg = "agent too old for the bridge actions — Update agent to 0.12.13 first"
        raise AgentError(msg)
    return body


# --- validation from this machine ----------------------------------------------
def tcp_open(ip, port, timeout=6):
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def external_checks(node, https_port, landing_sha=None, _tcp=tcp_open, _get=None):
    """What the node looks like from outside — the only view that includes the
    provider firewall. Returns a list of {name, ok, gate, detail}."""
    ip, host = node["ip"], node["hostname"]
    checks = []

    def add(name, ok, detail="", gate=True):
        checks.append({"name": name, "ok": bool(ok), "gate": gate, "detail": detail})

    for port, what, gate in ((80, "landing page (http)", True), (443, "bridge TLS", True),
                             (https_port, "HTTPS", True), (4443, "bridge TLS (old port)", True),
                             (4422, "bridge SSH (old port)", True), (2222, "bridge SSH", False),
                             (9001, "WSS", True), (8080, "nym-node API", True)):
        ok = _tcp(ip, port)
        add(f"tcp/{port} reachable ({what})", ok,
            "" if ok else "closed from here — node firewall or provider firewall/security group",
            gate)

    get = _get or (lambda url, **kw: httpx.get(url, timeout=15, **kw))
    try:
        resolved = socket.gethostbyname(host)
        add(f"{host} resolves to the node", resolved == ip,
            "" if resolved == ip else f"resolves to {resolved}, node is {ip}", gate=False)
    except OSError as e:
        add(f"{host} resolves", False, str(e), gate=False)
    try:
        r = get(f"http://{host}/")
        ok = r.status_code == 200
        detail = "" if ok else f"HTTP {r.status_code}"
        if ok and landing_sha:
            same = hashlib.sha256(r.content).hexdigest() == landing_sha
            ok, detail = same, ("" if same else "served page differs from the page before the upgrade")
        add(f"http://{host}/ serves the landing page", ok, detail)
    except Exception as e:
        add(f"http://{host}/ serves the landing page", False, f"{type(e).__name__}: {e}")
    try:
        r = get(f"https://{host}:{https_port}/")
        add(f"https://{host}:{https_port}/ answers with a valid certificate",
            r.status_code < 500, f"HTTP {r.status_code}")
    except Exception as e:
        add(f"https://{host}:{https_port}/ answers with a valid certificate", False,
            f"{type(e).__name__}: {e}")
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
    if args.check or (st.get("passed") and not args.force):
        if not args.check:
            say("  node-side checks already pass — skipping the steps (use --force to re-run them)")
            res["skipped_steps"] = True
        final_checks = st["checks"]
    else:
        params = {"hostname": node["hostname"], "email": args.email,
                  "https_port": args.https_port, "steps": args.steps,
                  "node_id": node.get("node_id"),
                  "scripts": {s: scripts[s] for s in args.steps}}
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
            f"{started.get('node_cfg') or 'n/a'}")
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
    ext = external_checks(node, args.https_port, landing_sha)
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
    ap.add_argument("--steps", default=",".join(STEPS),
                    help="subset of nginx,bridge,ntm (default: all, always in that order)")
    ap.add_argument("--https-port", type=int, default=8443)
    ap.add_argument("--force", action="store_true", help="run the steps even if the checks already pass")
    ap.add_argument("--continue-on-error", action="store_true")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    ap.add_argument("--refresh-upstream", action="store_true", help="re-download the upstream scripts")
    ap.add_argument("--accept-upstream-change", action="store_true")
    ap.add_argument("--maestro", default=os.environ.get("MAESTRO_URL", "http://127.0.0.1:7766"))
    args = ap.parse_args(argv)

    args.steps = [s for s in STEPS if s in {x.strip() for x in args.steps.split(",")}]
    if not args.steps:
        raise SystemExit("--steps: nothing left (choose from nginx,bridge,ntm)")
    if not args.check and not EMAIL_RE.match(args.email or ""):
        raise SystemExit("--email is required for a real run (certbot contact address)")

    nodes = pick_nodes(fetch_nodes(args.maestro), args)
    ctx = mtls_context()
    old = [n["name"] for n in nodes
           if version_tuple((n.get("status") or {}).get("agent_version")) < MIN_AGENT]
    if old:
        raise SystemExit("these nodes need Update agent (>= 0.12.13) first: " + ", ".join(old))

    scripts = {}
    if not args.check:
        say("upstream scripts:")
        scripts = load_scripts(args.steps, args.accept_upstream_change, args.refresh_upstream)
        say(f"\nAbout to run [{', '.join(args.steps)}] with HTTPS on {args.https_port} on "
            f"{len(nodes)} node(s), one after the other:\n  " + ", ".join(n["name"] for n in nodes))
        say("Each node's nginx and nym-bridge restart; nym-node itself is not restarted.")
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
        say(f"  {mark(r['ok'])} {r['name']:6} " + ("ok" if r["ok"] else r.get("error", "failed")))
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

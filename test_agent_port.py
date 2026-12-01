"""Orchestrator-side agent port migration, end to end against a real agent over
real mTLS: prepare -> probe -> commit -> restart -> registry. Also the paths that
must leave everything untouched. Run: .venv/bin/python test_agent_port.py"""
import asyncio
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent
TMP = Path(tempfile.mkdtemp())
os.environ["MAESTRO_PKI"] = str(TMP / "pki")
os.environ["MAESTRO_DB"] = str(TMP / "maestro.db")
os.environ["MAESTRO_POLL"] = "0"

OLD, NEW, BUSY = 8463, 8464, 8465
sys.path.insert(0, str(ROOT))
import pki  # noqa: E402
import app as appmod  # noqa: E402

ok = fail = 0


def check(label, cond):
    global ok, fail
    if cond:
        ok += 1; print(f"  pass  {label}")
    else:
        fail += 1; print(f"  FAIL  {label}")


def wait_port(port, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.15)
    return False


pdir = Path(os.environ["MAESTRO_PKI"])
pki.init_ca(pdir)
bundle, _fp = pki.enroll(pdir, "T1", "127.0.0.1", OLD, dist_root=TMP / "dist")
env_file = bundle / "agent.env"
check("enroll writes the requested port into agent.env",
      f"MAESTRO_AGENT_PORT={OLD}\n" in env_file.read_text())

store = appmod.Store(os.environ["MAESTRO_DB"], appmod.SCHEMA)
app_ = SimpleNamespace(state=SimpleNamespace(store=store, pki=appmod.Pki(pdir)))
check("a node created without a port defaults to 8484",
      store.get_node(store.create_node(
          {"node_id": "dflt", "name": "DFLT", "ip": "192.0.2.9"}))["agent_port"] == 8484)
uid = store.create_node({"node_id": "t1", "name": "T1", "ip": "127.0.0.1", "agent_port": OLD})

base_env = dict(os.environ, MAESTRO_AGENT_HOST="127.0.0.1",
                MAESTRO_AGENT_CERTDIR=str(bundle), MAESTRO_AGENT_FIREWALL="0",
                MAESTRO_NYM_PORT="59999", MAESTRO_NYM_SERVICE="nonexistent.service")
state = {"proc": None, "stop": False, "restarts": 0}


def env_port():
    for l in env_file.read_text().splitlines():
        if l.startswith("MAESTRO_AGENT_PORT="):
            return l.split("=", 1)[1]


def spawn():
    state["proc"] = subprocess.Popen(
        [sys.executable, str(bundle / "agent.py")],
        env=dict(base_env, MAESTRO_AGENT_PORT=env_port()),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def fake_systemd():
    """Stand-in for `systemctl restart`: when agent.env changes, restart the agent
    with the port from the file — exactly what the unit's EnvironmentFile does."""
    seen = env_port()
    while not state["stop"]:
        time.sleep(0.2)
        cur = env_port()
        if cur != seen:
            seen = cur
            time.sleep(1.0)           # the real restart is scheduled 2s out
            state["proc"].terminate()
            state["proc"].wait(timeout=5)
            spawn()
            state["restarts"] += 1


def migrate(port):
    return asyncio.run(appmod._migrate_agent_port(app_, store, store.get_node(uid), port))


spawn()
blocker = socket.socket()
try:
    check("agent up on the old port", wait_port(OLD))

    # a port that cannot be bound on the node: nothing may change
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", BUSY))
    blocker.listen(1)
    r = migrate(BUSY)
    check("unbindable port fails cleanly",
          r["ok"] is False and "cannot listen" in r.get("error", ""))
    check("…registry and agent.env untouched",
          store.get_node(uid)["agent_port"] == OLD and env_port() == str(OLD))

    # the new port is "firewalled": the probe fails -> abort, nothing changes
    real_status = appmod._agent_status_at

    async def blocked(a, node, port, timeout=8.0):
        return None if port == NEW else await real_status(a, node, port, timeout)
    appmod._agent_status_at = blocked
    _sleep = asyncio.sleep

    async def fast_sleep(s):
        await _sleep(0)
    appmod.asyncio.sleep = fast_sleep
    r = migrate(NEW)
    appmod.asyncio.sleep = _sleep
    appmod._agent_status_at = real_status
    check("unreachable new port is reported as a firewall problem",
          r["ok"] is False and "not reachable from the orchestrator" in r.get("error", ""))
    check("…registry and agent.env untouched, trial listener stopped",
          store.get_node(uid)["agent_port"] == OLD and env_port() == str(OLD)
          and not wait_port(NEW, timeout=1) and state["restarts"] == 0)

    # the real thing
    t = threading.Thread(target=fake_systemd, daemon=True)
    t.start()
    r = migrate(NEW)
    check("migration succeeds", r.get("ok") is True)
    check("registry now points at the new port", store.get_node(uid)["agent_port"] == NEW)
    check("agent.env carries the new port, agent restarted once",
          env_port() == str(NEW) and state["restarts"] == 1)
    check("agent answers on the new port only",
          wait_port(NEW) and not wait_port(OLD, timeout=1))
    check("result carries the steps and the firewall report",
          len(r.get("steps", [])) >= 4 and isinstance(r.get("firewall"), dict))

    r = migrate(NEW)
    check("re-running is a no-op", r.get("ok") is True and r.get("already") is True)

    # a run that died between commit and registry update: registry stale, agent moved
    store.update_node(uid, {"agent_port": OLD})
    r = migrate(NEW)
    check("stale registry is re-adopted from the agent's real listen port",
          r.get("ok") is True and store.get_node(uid)["agent_port"] == NEW)

    # old agents answer 'unknown action'
    real_exec = appmod.agent_exec

    async def old_agent(a, node, action, params=None, timeout=40):
        import httpx
        req = httpx.Request("POST", "https://x/v1/exec")
        raise httpx.HTTPStatusError("400", request=req, response=httpx.Response(
            400, json={"error": f"unknown action: {action}"}, request=req))
    appmod.agent_exec = old_agent
    store.update_node(uid, {"agent_port": OLD})
    r = migrate(NEW)
    appmod.agent_exec = real_exec
    check("old agent gets an 'Update agent' hint, registry untouched",
          r["ok"] is False and "0.12.10" in r.get("error", "")
          and store.get_node(uid)["agent_port"] == OLD)
finally:
    state["stop"] = True
    blocker.close()
    if state["proc"]:
        state["proc"].terminate()
        try:
            state["proc"].wait(timeout=5)
        except Exception:
            state["proc"].kill()

print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)

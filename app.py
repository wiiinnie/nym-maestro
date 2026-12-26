"""nym maestro — local orchestrator.

Runs on your Mac. Serves the dashboard and owns the node registry. Connects out
to node agents over mTLS (added in slice 2). Bind to localhost only.

    pip install -r requirements.txt
    python app.py                 # http://127.0.0.1:7766
    python app.py --addr 127.0.0.1:7766 --db ~/.nym-maestro/maestro.db
"""
import argparse
import asyncio
import contextlib
import hashlib
import html as html_mod
import hmac
import json
import os
import re
import ssl
import ipaddress
import subprocess
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, field_validator

from store import Conflict, Store
import abuse
import blocklist
import distro
import hoster
import landing
import nyx
import wallet

# Python 3.14+ deprecated asyncio.iscoroutinefunction, but some stdlib asyncio
# paths (wait_for / ensure_future) still call it internally, so a noisy
# DeprecationWarning gets attributed to our await sites. It's not from our code
# and is harmless; silence just that one message so the console stays clean.
import warnings
warnings.filterwarnings(
    "ignore",
    category=DeprecationWarning,
    message=r".*iscoroutinefunction.*is deprecated.*",
)

VERSION = "0.1.0"
BASE = Path(__file__).resolve().parent
INDEX_PATH = (BASE / "web" / "index.html")
INDEX_HTML = INDEX_PATH.read_bytes()   # fallback if the file can't be read at request time
BACKUPS = Path(os.environ.get("MAESTRO_BACKUPS") or (BASE / "backups"))
SSH_DIR = Path(os.environ.get("MAESTRO_SSH_DIR") or (Path.home() / ".nym-maestro" / "ssh"))
SSH_USER = os.environ.get("MAESTRO_SSH_USER", "")
# The public notice page each gateway serves. The master here is the single
# source of truth; the copy under serve/ is what gets pushed to the nodes.
LANDING_DIR = Path(os.environ.get("MAESTRO_LANDING_DIR")
                   or (Path.home() / ".nym-maestro" / "landing"))
LANDING_MASTER = LANDING_DIR / "master.html"
LANDING_SERVE = LANDING_DIR / "serve" / "index.html"
LANDING_MAX_BYTES = 4 << 20   # keep in step with the agent's own cap

_COUNTRY_NAME_TO_ISO2 = {
    "austria": "AT", "belgium": "BE", "bulgaria": "BG", "switzerland": "CH",
    "czechia": "CZ", "czech republic": "CZ", "germany": "DE", "denmark": "DK",
    "spain": "ES", "finland": "FI", "france": "FR", "united kingdom": "GB",
    "great britain": "GB", "greece": "GR", "hungary": "HU", "ireland": "IE",
    "italy": "IT", "luxembourg": "LU", "lithuania": "LT", "latvia": "LV",
    "moldova": "MD", "netherlands": "NL", "norway": "NO", "poland": "PL",
    "portugal": "PT", "romania": "RO", "serbia": "RS", "sweden": "SE",
    "slovakia": "SK", "slovenia": "SI", "ukraine": "UA", "russia": "RU",
    "united states": "US", "united states of america": "US", "usa": "US",
    "canada": "CA", "mexico": "MX", "brazil": "BR", "argentina": "AR",
    "australia": "AU", "new zealand": "NZ", "japan": "JP", "south korea": "KR",
    "korea": "KR", "china": "CN", "hong kong": "HK", "taiwan": "TW",
    "singapore": "SG", "india": "IN", "indonesia": "ID", "vietnam": "VN",
    "thailand": "TH", "malaysia": "MY", "philippines": "PH", "turkey": "TR",
    "israel": "IL", "united arab emirates": "AE", "south africa": "ZA",
    "estonia": "EE", "iceland": "IS", "cyprus": "CY", "croatia": "HR",
    "chile": "CL", "colombia": "CO", "kazakhstan": "KZ", "georgia": "GE",
}

# Reverse map for display ("FI" -> "Finland"); the first name listed for a
# code wins, so keep the preferred spelling first above (e.g. "czechia").
_ISO2_TO_COUNTRY = {}
for _n, _c in _COUNTRY_NAME_TO_ISO2.items():
    _ISO2_TO_COUNTRY.setdefault(_c, _n.title())

# --- Nym network topology (IP -> country), for placing 1789 peers on the map -
# Topology source: the unified /described endpoint returns every node type
# (gateways + mixnodes) with host_information.ip_address + auxiliary_details.location.
# The legacy /gateways and /mixnodes/active endpoints were removed post-smoosh (404).
NYM_TOPOLOGY_URLS = [
    u.strip() for u in os.environ.get(
        "MAESTRO_NYM_TOPOLOGY_URLS",
        "https://validator.nymtech.net/api/v1/nym-nodes/described",
    ).split(",") if u.strip()
]
_NYM_TOPO_CACHE = {"at": 0.0, "map": {}}
_NYM_TOPO_TTL = float(os.environ.get("MAESTRO_NYM_TOPOLOGY_TTL", "3600"))

# --- Nym stake / saturation (per bonded node), for the fleet table -----------
# total stake = rewarding_details.operator + .delegates (unym); saturation =
# total / interval.stake_saturation_point from the epoch reward params.
NYM_BONDED_URL = os.environ.get(
    "MAESTRO_NYM_BONDED_URL",
    "https://validator.nymtech.net/api/v1/nym-nodes/bonded")
NYM_REWARD_PARAMS_URL = os.environ.get(
    "MAESTRO_NYM_REWARD_PARAMS_URL",
    "https://validator.nymtech.net/api/v1/epoch/reward_params")
_NYM_STAKE_CACHE = {"at": 0.0, "map": {}}
_NYM_STAKE_TTL = float(os.environ.get("MAESTRO_NYM_STAKE_TTL", "900"))
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_HEX6 = set("0123456789abcdefABCDEF:.")


def _norm_ip(s):
    try:
        return ipaddress.ip_address(s.strip()).compressed
    except Exception:
        return None


def _maybe_ip(s):
    """Normalize s to an IP (v4 or v6) if it plausibly is one, else None.

    Gated so we don't run ipaddress.parse on every base58 key / timestamp.
    """
    if _IPV4_RE.match(s):
        return _norm_ip(s)
    if ":" in s and s and all(c in _HEX6 for c in s):
        return _norm_ip(s)
    return None


def _node_info(node):
    """Collect normalized IPs, country, and hostname within one node object."""
    ips, country, host = [], None, None

    def walk(x):
        nonlocal country, host
        if isinstance(x, dict):
            for k, v in x.items():
                kl = k.lower()
                if (kl in ("country_code", "country",
                           "two_letter_iso_country_code", "location")
                        and isinstance(v, str) and v.strip() and not country):
                    country = v.strip()
                if kl == "hostname" and isinstance(v, str) and v.strip() and not host:
                    host = v.strip()
                walk(v)
        elif isinstance(x, list):
            for e in x:
                walk(e)
        elif isinstance(x, str):
            n = _maybe_ip(x)
            if n:
                ips.append(n)
    walk(node)
    return ips, country, host


def _harvest_nodes(obj, into):
    """Find lists of node objects and map each node's IPs to {cc, host}.

    Tolerant to API shape: a node is any dict element of a list; IP, country,
    and hostname may live in different sub-objects of that node. Handles both
    IPv4 and (normalized) IPv6.
    """
    if isinstance(obj, list):
        for e in obj:
            if isinstance(e, dict):
                ips, cc, host = _node_info(e)
                if (cc or host) and ips:
                    for ip in ips:
                        rec = into.setdefault(ip, {})
                        if cc and "cc" not in rec:
                            rec["cc"] = cc
                        if host and "host" not in rec:
                            rec["host"] = host
                else:
                    _harvest_nodes(e, into)
            else:
                _harvest_nodes(e, into)
    elif isinstance(obj, dict):
        for v in obj.values():
            _harvest_nodes(v, into)


async def fetch_nym_topology(force=False):
    now = time.time()
    if not force and _NYM_TOPO_CACHE["map"] and (now - _NYM_TOPO_CACHE["at"]) < _NYM_TOPO_TTL:
        return _NYM_TOPO_CACHE["map"]
    merged = {}
    async with httpx.AsyncClient(timeout=25, follow_redirects=True) as client:
        for url in NYM_TOPOLOGY_URLS:
            try:
                r = await client.get(url)
                r.raise_for_status()
                data = r.json()
                _harvest_nodes(data, merged)
                # follow pagination if the endpoint reports more pages than it returned
                pg = data.get("pagination") if isinstance(data, dict) else None
                if pg:
                    total = int(pg.get("total") or 0)
                    size = int(pg.get("size") or 0)
                    page = int(pg.get("page") or 0)
                    got = size
                    guard = 0
                    while size and got < total and guard < 30:
                        page += 1
                        guard += 1
                        sep = "&" if "?" in url else "?"
                        rp = await client.get(f"{url}{sep}page={page}&size={size}")
                        rp.raise_for_status()
                        _harvest_nodes(rp.json(), merged)
                        got += size
            except Exception:
                continue
    if merged:
        _NYM_TOPO_CACHE["map"] = merged
        _NYM_TOPO_CACHE["at"] = now
    return _NYM_TOPO_CACHE["map"]


def _harvest_stake(data, sat_point, into):
    """Map bonded-node host (IP or hostname) -> stake record."""
    for e in data.get("data") or []:
        if not isinstance(e, dict):
            continue
        bi = e.get("bond_information") or {}
        rd = e.get("rewarding_details") or {}
        host = str((bi.get("node") or {}).get("host") or "").strip()
        if not host:
            continue
        try:
            total = float(rd.get("operator") or 0) + float(rd.get("delegates") or 0)
        except (TypeError, ValueError):
            continue
        rec = {
            "nym_node_id": bi.get("node_id"),
            "identity_key": (bi.get("node") or {}).get("identity_key"),
            "total_stake": total / 1e6,                      # NYM
            "saturation": (total / sat_point) if sat_point else None,
        }
        key = _norm_ip(host) or host.lower()
        into.setdefault(key, rec)


async def fetch_nym_stake(force=False):
    now = time.time()
    if not force and _NYM_STAKE_CACHE["map"] and (now - _NYM_STAKE_CACHE["at"]) < _NYM_STAKE_TTL:
        return _NYM_STAKE_CACHE["map"]
    merged = {}
    try:
        async with httpx.AsyncClient(timeout=25, follow_redirects=True) as client:
            rp = await client.get(NYM_REWARD_PARAMS_URL)
            rp.raise_for_status()
            sat_point = float((rp.json().get("interval") or {}).get("stake_saturation_point") or 0)
            r = await client.get(NYM_BONDED_URL)
            r.raise_for_status()
            data = r.json()
            _harvest_stake(data, sat_point, merged)
            pg = data.get("pagination") if isinstance(data, dict) else None
            if pg:
                total = int(pg.get("total") or 0)
                size = int(pg.get("size") or 0)
                page = int(pg.get("page") or 0)
                got = size
                guard = 0
                while size and got < total and guard < 30:
                    page += 1
                    guard += 1
                    sep = "&" if "?" in NYM_BONDED_URL else "?"
                    rn = await client.get(f"{NYM_BONDED_URL}{sep}page={page}&size={size}")
                    rn.raise_for_status()
                    _harvest_stake(rn.json(), sat_point, merged)
                    got += size
    except Exception:
        return _NYM_STAKE_CACHE["map"]
    if merged:
        _NYM_STAKE_CACHE["map"] = merged
        _NYM_STAKE_CACHE["at"] = now
    return _NYM_STAKE_CACHE["map"]


def _iso2(country: str):
    """Normalise a country string (code or full name) to an upper ISO-2 code."""
    if not country:
        return None
    c = country.strip()
    if len(c) == 2 and c.isalpha():
        return c.upper()
    return _COUNTRY_NAME_TO_ISO2.get(c.lower())


# --- client/peer IP geolocation + reverse DNS -------------------------------
# Location comes from GeoIP on the raw IP (uniform for every endpoint, and the
# only thing that works for clients, which are never in the topology). The Nym
# topology is still used for fleet detection + advertised node hostnames.
# Mode is runtime-toggleable from the UI and persisted to a small settings file.
MAESTRO_GEOIP_DB = os.environ.get("MAESTRO_GEOIP_DB", "").strip()
MAESTRO_SETTINGS = Path(os.environ.get("MAESTRO_SETTINGS")
                        or (Path.home() / ".nym-maestro" / "settings.json"))
_GEOIP_TTL = float(os.environ.get("MAESTRO_GEOIP_TTL", "86400"))
_GEOIP_CACHE = {}
_PTR_CACHE = {}
_geoip_reader = None
_GEOIP_MAX = 300

_SETTINGS = {"geoip": os.environ.get("MAESTRO_GEOIP", "off").strip().lower()}


def _load_settings():
    try:
        if MAESTRO_SETTINGS.exists():
            data = json.loads(MAESTRO_SETTINGS.read_text())
            if isinstance(data, dict) and data.get("geoip") in ("off", "ipapi", "mmdb"):
                _SETTINGS["geoip"] = data["geoip"]
    except Exception:
        pass


_load_settings()


def _geoip_mode():
    return _SETTINGS.get("geoip", "off")


def set_geoip_mode(mode):
    if mode not in ("off", "ipapi", "mmdb"):
        raise ValueError("bad mode")
    _SETTINGS["geoip"] = mode
    try:
        MAESTRO_SETTINGS.parent.mkdir(parents=True, exist_ok=True)
        MAESTRO_SETTINGS.write_text(json.dumps(_SETTINGS))
    except Exception:
        pass


def _unmap(ip):
    """::ffff:1.2.3.4  ->  1.2.3.4  (IPv4-mapped IPv6, e.g. v4 clients on a v6 socket)."""
    s = (ip or "").strip()
    try:
        a = ipaddress.ip_address(s)
        m = getattr(a, "ipv4_mapped", None)
        if m is not None:
            return str(m)
    except Exception:
        pass
    return s


def _is_public_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local
                    or a.is_multicast or a.is_reserved or a.is_unspecified)
    except Exception:
        return False


def _geoip_mmdb(todo, out, now):
    global _geoip_reader
    if not todo or not MAESTRO_GEOIP_DB:
        return
    try:
        import geoip2.database
        if _geoip_reader is None:
            _geoip_reader = geoip2.database.Reader(MAESTRO_GEOIP_DB)
    except Exception:
        return
    for ip in todo:
        try:
            r = _geoip_reader.city(ip)
            rec = {"cc": r.country.iso_code, "country": r.country.name,
                   "city": r.city.name, "lat": r.location.latitude, "lon": r.location.longitude}
            out[ip] = rec
            _GEOIP_CACHE[ip] = {"rec": rec, "at": now}
        except Exception:
            continue


async def _geoip_ipapi(todo, out, now):
    if not todo:
        return
    url = "http://ip-api.com/batch?fields=query,status,countryCode,country,city,lat,lon"
    async with httpx.AsyncClient(timeout=15) as client:
        for i in range(0, len(todo), 100):
            chunk = todo[i:i + 100]
            try:
                r = await client.post(url, json=chunk)
                r.raise_for_status()
                for item in r.json():
                    if item.get("status") == "success":
                        ip = item.get("query")
                        rec = {"cc": item.get("countryCode"), "country": item.get("country"),
                               "city": item.get("city"), "lat": item.get("lat"), "lon": item.get("lon")}
                        out[ip] = rec
                        _GEOIP_CACHE[ip] = {"rec": rec, "at": now}
            except Exception:
                continue


async def geolocate_ips(ips):
    """Resolve public IPs to {cc, country, city, lat, lon} per the current mode."""
    mode = _geoip_mode()
    if mode == "off":
        return {}
    now = time.time()
    out, todo = {}, []
    seen = set()
    for raw in ips:
        ip = _unmap(raw)
        if ip in seen or not _is_public_ip(ip):
            continue
        seen.add(ip)
        c = _GEOIP_CACHE.get(ip)
        if c and (now - c["at"]) < _GEOIP_TTL:
            out[ip] = c["rec"]
        elif len(todo) < _GEOIP_MAX:
            todo.append(ip)
    if mode == "mmdb":
        _geoip_mmdb(todo, out, now)
    elif mode == "ipapi":
        await _geoip_ipapi(todo, out, now)
    return out


def _ptr_lookup(ip):
    import socket
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


async def resolve_ptr(ips, budget=1.5):
    """Resolve reverse-DNS names, awaiting up to `budget` seconds so the first
    render already has most hostnames; cached results are instant and anything
    that doesn't finish in time fills the cache for the next call. Off when
    location is off."""
    if _geoip_mode() == "off":
        return {}
    now = time.time()
    out, todo = {}, []
    seen = set()
    for raw in ips:
        ip = _unmap(raw)
        if ip in seen or not _is_public_ip(ip):
            continue
        seen.add(ip)
        c = _PTR_CACHE.get(ip)
        if c is not None and (now - c["at"]) < _GEOIP_TTL:
            if c["host"]:
                out[ip] = c["host"]
        else:
            todo.append(ip)
    if not todo:
        return out
    loop = asyncio.get_running_loop()
    sem = asyncio.Semaphore(24)

    async def one(ip):
        async with sem:
            try:
                host = await asyncio.wait_for(loop.run_in_executor(None, _ptr_lookup, ip), 1.2)
            except Exception:
                host = None
            _PTR_CACHE[ip] = {"host": host, "at": time.time()}
            if host:
                out[ip] = host
    try:
        await asyncio.wait_for(
            asyncio.gather(*[one(ip) for ip in todo[:120]], return_exceptions=True), budget)
    except asyncio.TimeoutError:
        pass
    return out


_SSH_SEM = None


def _ssh_sem():
    # Limit concurrent ssh probes so a whole-fleet batch doesn't open 20+ handshakes at once.
    global _SSH_SEM
    if _SSH_SEM is None:
        _SSH_SEM = asyncio.Semaphore(int(os.environ.get("MAESTRO_SSH_CONCURRENCY", "6")))
    return _SSH_SEM


def ensure_ssh_key():
    """Generate (once) and return maestro's managed ed25519 keypair on this Mac.

    The private key never leaves this machine; only the public key is pushed.
    """
    SSH_DIR.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(Exception):
        os.chmod(SSH_DIR, 0o700)
    key = SSH_DIR / "id_maestro"
    if not key.exists():
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(key),
                        "-C", "nym-maestro"], check=True, capture_output=True, timeout=30)
    pub = (SSH_DIR / "id_maestro.pub").read_text().strip()
    return str(key), pub


async def ssh_verify_login(node: dict, port: int = 22, timeout: float = 20.0, attempts: int = 2):
    """Confirm a real key-based SSH login as SSH_USER works. Returns (ok, detail).

    Each node uses its own known_hosts file so parallel probes never race on a
    shared file, and probes are throttled by a semaphore + retried once.
    """
    key = SSH_DIR / "id_maestro"
    if not key.exists():
        return False, "no managed key yet"
    khdir = SSH_DIR / "known_hosts.d"
    khdir.mkdir(parents=True, exist_ok=True)
    # ip is validated as a bare address on create/patch; sanitize here too so a
    # legacy/bad stored value can never traverse out of known_hosts.d.
    kh = khdir / re.sub(r"[^0-9A-Za-z._-]", "_", node["ip"])
    cmd = ["ssh", "-i", str(key), "-o", "BatchMode=yes",
           "-o", "StrictHostKeyChecking=accept-new",
           "-o", f"UserKnownHostsFile={kh}",
           "-o", "ConnectTimeout=10", "-p", str(port),
           f"{SSH_USER}@{node['ip']}", "echo nym-maestro-ok"]
    last = "login failed"
    for i in range(attempts):
        async with _ssh_sem():
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
                out, err = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            except asyncio.TimeoutError:
                with contextlib.suppress(Exception):
                    proc.kill()
                last = "ssh timed out"
                out = err = b""
            except Exception as e:
                last = str(e)
                out = err = b""
            else:
                if proc.returncode == 0 and b"nym-maestro-ok" in out:
                    detail = (out + err).decode("utf-8", "replace").strip()
                    return True, (detail[-300:] if detail else "ok")
                last = (out + err).decode("utf-8", "replace").strip() or "login failed"
        if i + 1 < attempts:
            await asyncio.sleep(0.6)
    return False, last[-300:]
SCHEMA = (BASE / "schema.sql").read_text()


def default_db() -> str:
    return os.environ.get("MAESTRO_DB") or str(
        Path.home() / ".nym-maestro" / "maestro.db"
    )


def pki_dir() -> Path:
    return Path(os.environ.get("MAESTRO_PKI") or (Path.home() / ".nym-maestro" / "pki"))


class Pki:
    def __init__(self, d: Path):
        self.ca_cert = str(d / "ca.crt")
        self.client_cert = str(d / "orchestrator.crt")
        self.client_key = str(d / "orchestrator.key")

    def ready(self) -> bool:
        return all(Path(p).exists() for p in (self.ca_cert, self.client_cert, self.client_key))

    def mtls_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(cafile=self.ca_cert)
        ctx.load_cert_chain(certfile=self.client_cert, keyfile=self.client_key)
        return ctx


async def _poll_one(client: httpx.AsyncClient, node: dict):
    url = f"https://{node['ip']}:{node['agent_port']}/v1/status"
    try:
        r = await client.get(url)
        r.raise_for_status()
        return r.json()
    except Exception:
        return None


async def poll_all(app: FastAPI) -> dict:
    store, pki = app.state.store, app.state.pki
    nodes = [n for n in store.list_nodes() if n["enabled"]]
    if not nodes:
        return {"polled": 0, "reachable": 0}

    async with httpx.AsyncClient(verify=pki.mtls_context(), timeout=8.0) as client:
        results = await asyncio.gather(*[_poll_one(client, n) for n in nodes])

    reachable = 0
    for node, res in zip(nodes, results):
        if not res:
            store.upsert_status(node["uid"], reachable=False)
            continue
        reachable += 1
        nym = res.get("nym") or {}
        store.upsert_status(
            node["uid"], reachable=True,
            version=nym.get("version"), mode=nym.get("mode"),
            mixnode=nym.get("mixnode"), entry=nym.get("entry"),
            exit=nym.get("exit"), wireguard=nym.get("wireguard"),
            service_active=res.get("service_active"),
            fail2ban_banned=res.get("fail2ban_banned"),
            traffic=res.get("traffic"), traffic_bytes=res.get("traffic_bytes"),
            throughput=res.get("throughput"),
            agent_version=res.get("agent_version"), agent_sha=res.get("agent_sha"),
            extra_blocks=res.get("extra_blocks"),
            nym_node_since=res.get("nym_node_since"),
            uplink_device=res.get("uplink_device"),
            boot_since=res.get("boot_since"),
            traffic_dir=res.get("traffic_dir"),
            throughput_dir=res.get("throughput_dir"),
            disk=res.get("disk"),
            os_info=res.get("os"),
            concurrency=res.get("concurrency"),
            tls=res.get("tls"),
            nat=res.get("nat"),
        )
    return {"polled": len(nodes), "reachable": reachable}


ALLOWED_EXEC = {"restart", "toggle", "upgrade"}


async def agent_exec(app: FastAPI, node: dict, action: str, params=None, timeout=40):
    url = f"https://{node['ip']}:{node['agent_port']}/v1/exec"
    async with httpx.AsyncClient(verify=app.state.pki.mtls_context(), timeout=timeout) as client:
        r = await client.post(url, json={"action": action, "params": params or {}})
        r.raise_for_status()
        return r.json()


async def download_backup(app: FastAPI, node: dict, name: str, dest: Path, timeout=900):
    """Stream a staged backup from the agent to local disk; return its sha256."""
    url = f"https://{node['ip']}:{node['agent_port']}/v1/backup"
    h = hashlib.sha256()
    async with httpx.AsyncClient(verify=app.state.pki.mtls_context(), timeout=timeout) as client:
        async with client.stream("GET", url, params={"name": name}) as r:
            r.raise_for_status()
            with open(dest, "wb") as f:
                async for chunk in r.aiter_bytes(1 << 16):
                    f.write(chunk)
                    h.update(chunk)
    return h.hexdigest()


async def repoll_nodes(app: FastAPI, nodes: list):
    store, pki = app.state.store, app.state.pki
    try:
        async with httpx.AsyncClient(verify=pki.mtls_context(), timeout=8.0) as client:
            results = await asyncio.gather(*[_poll_one(client, n) for n in nodes])
    except Exception:
        return
    for node, res in zip(nodes, results):
        if not res:
            store.upsert_status(node["uid"], reachable=False)
            continue
        nym = res.get("nym") or {}
        store.upsert_status(
            node["uid"], reachable=True,
            version=nym.get("version"), mode=nym.get("mode"),
            mixnode=nym.get("mixnode"), entry=nym.get("entry"),
            exit=nym.get("exit"), wireguard=nym.get("wireguard"),
            service_active=res.get("service_active"),
            fail2ban_banned=res.get("fail2ban_banned"),
            traffic=res.get("traffic"), traffic_bytes=res.get("traffic_bytes"),
            throughput=res.get("throughput"),
            agent_version=res.get("agent_version"), agent_sha=res.get("agent_sha"),
            extra_blocks=res.get("extra_blocks"),
            nym_node_since=res.get("nym_node_since"),
            uplink_device=res.get("uplink_device"),
            boot_since=res.get("boot_since"),
            traffic_dir=res.get("traffic_dir"),
            throughput_dir=res.get("throughput_dir"),
            disk=res.get("disk"),
            os_info=res.get("os"),
            concurrency=res.get("concurrency"),
            tls=res.get("tls"),
            nat=res.get("nat"),
        )


async def _poll_loop(app: FastAPI, interval: int):
    if interval <= 0:
        return
    while True:
        try:
            if app.state.pki.ready():
                await poll_all(app)
        except Exception:
            pass
        await asyncio.sleep(interval)


# How many cursor-paginated /v1/history pages to pull per node per sync round. The
# agent caps each page at HISTORY_MAX_ROWS (10000 minute-buckets ~= 7 days), so a
# few pages cover any realistic backlog; the rest is caught up on later rounds.
_HISTORY_MAX_PAGES = int(os.environ.get("MAESTRO_HISTORY_MAX_PAGES", "8"))


async def _sync_history_one(client, store, node, kind):
    """Pull minute-bucketed history for one node+kind from its agent, starting at
    the stored cursor, following cursor pagination until caught up (bounded by
    _HISTORY_MAX_PAGES), backfilling idempotently. Advances the cursor as it goes.

    kind is 'tput' (throughput_history) or 'traffic' (traffic_history). The agent's
    history survives orchestrator downtime, so this backfills any gap since the last
    successful sync — that is what makes the throughput chart gap-free even when the
    orchestrator was stopped or moved to another host."""
    uid = node["uid"]
    since = store.get_history_cursor(uid, kind)
    base = f"https://{node['ip']}:{node['agent_port']}/v1/history"
    total = 0
    for _ in range(_HISTORY_MAX_PAGES):
        url = f"{base}?kind={kind}&since={since}"
        try:
            r = await client.get(url)
            r.raise_for_status()
            data = r.json()
        except Exception:
            break
        rows = data.get("rows") or []
        if not rows:
            break
        if kind == "tput":
            _, max_ts = store.backfill_throughput(uid, rows)
        else:
            _, max_ts = store.backfill_traffic(uid, rows)
        total += len(rows)
        if max_ts is None:
            break
        since = max_ts
        store.set_history_cursor(uid, kind, since)
        if not data.get("truncated"):
            break
    return total


async def sync_history_all(app: FastAPI) -> dict:
    """Backfill throughput + traffic history for every enabled node from its agent."""
    store, pki = app.state.store, app.state.pki
    nodes = [n for n in store.list_nodes() if n["enabled"]]
    if not nodes:
        return {"synced": 0}
    synced = 0
    async with httpx.AsyncClient(verify=pki.mtls_context(), timeout=30.0) as client:
        for node in nodes:
            for kind in ("tput", "traffic"):
                try:
                    synced += await _sync_history_one(client, store, node, kind)
                except Exception:
                    pass
    # trim our own copy to the retention window (agent already trims its side)
    store.prune_throughput()
    store.prune_traffic()
    return {"synced": synced}


async def _history_loop(app: FastAPI, interval: int):
    """Periodically backfill on-agent history. Runs less often than the status poll
    since the agent buckets at 1 minute; the default 300s (5 min) keeps the chart
    fresh while staying light. Agents older than 0.10.0 lack /v1/history and simply
    return errors, which are swallowed — those nodes keep whatever history exists."""
    if interval <= 0:
        return
    # small initial delay so the first status poll populates the node registry first
    await asyncio.sleep(5)
    while True:
        try:
            if app.state.pki.ready():
                await sync_history_all(app)
        except Exception:
            pass
        await asyncio.sleep(interval)


def _sum_bps(items):
    """Sum bits/s across connection items, skipping loopback endpoints."""
    total = 0.0
    for it in items or []:
        ip = (it.get("ip") or "")
        if ip.startswith("127.") or ip in ("::1", "0.0.0.0"):
            continue
        total += it.get("bps") or 0
    return total


async def record_onwire_once(app: FastAPI):
    """Sample each node's on-wire throughput (via the peers action) and record it,
    split into wg (51822 dVPN) and mix (1789 node-relay + 9000 mixnet clients).
    This is the on-wire plane — includes mixnet relay + cover — distinct from the
    exit-tunnel counters. Kept on a gentle cadence since the peers scan parses ss."""
    store = app.state.store
    nodes = [n for n in store.list_nodes() if n["enabled"]]
    if not nodes:
        return

    async def one(node):
        try:
            res = await agent_exec(app, node, "peers", {}, timeout=15)
        except Exception:
            return
        wg = _sum_bps(res.get("wg_clients"))
        mix = _sum_bps(res.get("peers")) + _sum_bps(res.get("clients"))
        store.record_onwire(node["uid"], time.time(), wg, mix)

    await asyncio.gather(*[one(n) for n in nodes])
    store.prune_onwire()


async def _onwire_loop(app: FastAPI, interval: int):
    if interval <= 0:
        return
    while True:
        try:
            if app.state.pki.ready():
                await record_onwire_once(app)
        except Exception:
            pass
        await asyncio.sleep(interval)


# --- per-node Nyx account balance (ticket-redemption funds) -------------------
# Each nym-node publishes its Nyx address on its own HTTP API (port 8080, plain
# http, no mTLS — this is the public node API, not the maestro agent). The balance
# is read from the Nyx LCDs already configured for the wallet feature. Slow-moving
# data, so it runs on its own timer, independent of the agent poll.
_NYX_SEM = asyncio.Semaphore(6)
_NYX_HEADERS = {"Accept": "application/json", "User-Agent": wallet.REST_UA}


async def _nyx_fetch_address(client, node):
    """Nyx address from the node's auxiliary-details, or (None, error)."""
    try:
        r = await client.get(nyx.aux_details_url(node["ip"]), headers=_NYX_HEADERS)
        r.raise_for_status()
        addr = nyx.parse_aux_details(r.json())
    except Exception as e:
        return None, f"node api: {type(e).__name__}"
    if not addr:
        return None, "node api: no nyx address in auxiliary-details"
    return addr, None


async def _nyx_fetch_balance(client, address):
    """Balance in uNYM from the first LCD that answers, or (None, error)."""
    last_err = "no endpoints configured"
    for base in wallet.NYX_REST_BASES:
        try:
            r = await client.get(base + nyx.balance_path(address), headers=_NYX_HEADERS)
            r.raise_for_status()
            unym = nyx.parse_balances(r.json())
        except httpx.HTTPStatusError as e:
            last_err = f"HTTP {e.response.status_code} @ {wallet._host(base)}"
            continue
        except Exception as e:
            last_err = f"{type(e).__name__} @ {wallet._host(base)}"
            continue
        if unym is None:
            last_err = f"unexpected balance payload @ {wallet._host(base)}"
            continue
        return unym, None
    return None, f"lcd: {last_err}"


async def _nyx_fetch_annotation(client, node_id):
    """nym-api's per-node annotation reduced to the chain-interaction bits, or
    (None, error). This is the network's own verdict (has_sufficient_tokens
    gates the config score) plus the feegrant flag and its cached balance."""
    try:
        r = await client.get(nyx.annotation_url(node_id), headers=_NYX_HEADERS)
        r.raise_for_status()
        net = nyx.parse_annotation(r.json())
    except Exception as e:
        return None, f"nym-api: {type(e).__name__}"
    if net is None:
        return None, "nym-api: unexpected annotation payload"
    return net, None


def _nym_node_id(node, stake):
    """Numeric nym-node id from the bonded-nodes cache (by IP, else hostname)."""
    nip = _norm_ip(node.get("ip", "")) or node.get("ip", "")
    rec = stake.get(nip) or stake.get((node.get("hostname") or "").strip().lower()) or {}
    nid = rec.get("nym_node_id")
    try:
        return int(nid) if nid is not None else None
    except (TypeError, ValueError):
        return None


async def _nyx_check_one(client, store, node, stake):
    async with _NYX_SEM:
        nid = _nym_node_id(node, stake)
        net = nerr = None
        if nid is not None:
            net, nerr = await _nyx_fetch_annotation(client, nid)
        addr, err = await _nyx_fetch_address(client, node)
        if not addr:
            # fall back to the last known address so a node whose API is down
            # still gets its balance checked
            prev = (node.get("nyx") or {}).get("address")
            if not prev:
                store.set_nyx(node["uid"], error=err, net=net)
                return {"uid": node["uid"], "ok": False, "error": err, "net": net}
            addr = prev
        unym, berr = await _nyx_fetch_balance(client, addr)
        error = berr or err or nerr
        store.set_nyx(node["uid"], address=addr, balance_unym=unym, error=error, net=net)
        return {"uid": node["uid"], "ok": unym is not None,
                "address": addr, "balance_unym": unym, "error": error, "net": net}


async def refresh_nyx_all(app: FastAPI) -> dict:
    store = app.state.store
    nodes = [n for n in store.list_nodes() if n["enabled"]]
    if not nodes:
        return {"checked": 0, "ok": 0, "low": 0, "threshold": nyx.MIN_NYM}
    stake = await fetch_nym_stake()   # node ids for the nym-api annotation
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        results = await asyncio.gather(*[_nyx_check_one(client, store, n, stake) for n in nodes])
    ok = [r for r in results if r["ok"]]
    low = 0
    for n in store.list_nodes():
        a = nyx.annotate(n.get("nyx"))
        if a and a["low"]:
            low += 1
    return {"checked": len(results), "ok": len(ok), "low": low,
            "threshold": nyx.MIN_NYM}


async def _nyx_loop(app: FastAPI, interval: int):
    if interval <= 0:
        return
    while True:
        try:
            await refresh_nyx_all(app)
        except Exception:
            pass
        await asyncio.sleep(interval)


# --- VPS hoster per node (origin AS of the node IP, via RIPEstat) -------------
# The node IPs are the public exit IPs (also on the landing page); only the IP
# is sent. Cached per node; refreshed on IP change or weekly (hoster.py).
_HOSTER_SEM = asyncio.Semaphore(4)
_HOSTER_HEADERS = {"Accept": "application/json", "User-Agent": "nym-maestro"}


async def _hoster_lookup(client, ip):
    """(asn, prefix, holder, error) for one IP."""
    try:
        r = await client.get(hoster.network_info_url(ip), headers=_HOSTER_HEADERS)
        r.raise_for_status()
        asn, prefix = hoster.parse_network_info(r.json())
    except Exception as e:
        return None, None, None, f"network-info: {type(e).__name__}"
    if asn is None:
        return None, prefix, None, "no origin AS announced for this IP"
    try:
        r = await client.get(hoster.as_overview_url(asn), headers=_HOSTER_HEADERS)
        r.raise_for_status()
        holder = hoster.parse_as_overview(r.json())
    except Exception as e:
        # the ASN alone still identifies a known hoster
        return asn, prefix, None, f"as-overview: {type(e).__name__}"
    return asn, prefix, holder, None


async def _hoster_check_one(client, store, node):
    ip = (node.get("ip") or "").strip()
    async with _HOSTER_SEM:
        asn, prefix, holder, err = await _hoster_lookup(client, ip)
    name = hoster.short_name(asn, holder) if asn else None
    if name and asn in hoster.KNOWN_ASNS:
        err = None                    # known ASN: holder text is optional
    store.set_hoster(node["uid"], ip, asn=asn, prefix=prefix, holder=holder,
                     name=name, error=None if name else err)
    return {"uid": node["uid"], "name": node["name"], "ok": bool(name), "hoster": name,
            "asn": asn, "error": None if name else err}


async def _hoster_on_change(app: FastAPI):
    if getattr(app.state, "hoster_poll", 0) > 0:
        await refresh_hosters(app)


async def refresh_hosters(app: FastAPI, force=False) -> dict:
    store = app.state.store
    now = time.time()
    nodes = [n for n in store.list_nodes()
             if hoster.is_public_ip(n.get("ip")) and (force or hoster.needs_lookup(n, now))]
    if not nodes:
        return {"checked": 0, "ok": 0, "results": []}
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        results = await asyncio.gather(*[_hoster_check_one(client, store, n) for n in nodes])
    return {"checked": len(results), "ok": sum(1 for r in results if r["ok"]),
            "results": list(results)}


async def _hoster_loop(app: FastAPI, interval: int):
    # cheap: each pass only looks up nodes that are new, moved or stale
    if interval <= 0:
        return
    while True:
        try:
            await refresh_hosters(app)
        except Exception:
            pass
        await asyncio.sleep(interval)


@asynccontextmanager
async def lifespan(app: FastAPI):
    db = default_db()
    Path(db).parent.mkdir(parents=True, exist_ok=True)
    app.state.store = Store(db, SCHEMA)
    app.state.pki = Pki(pki_dir())
    interval = int(os.environ.get("MAESTRO_POLL", "30"))
    onwire_interval = int(os.environ.get("MAESTRO_ONWIRE_POLL", "60"))
    history_interval = int(os.environ.get("MAESTRO_HISTORY_POLL", "300"))
    nyx_interval = int(os.environ.get("MAESTRO_NYX_POLL", "900"))
    task = asyncio.create_task(_poll_loop(app, interval))
    onwire_task = asyncio.create_task(_onwire_loop(app, onwire_interval))
    history_task = asyncio.create_task(_history_loop(app, history_interval))
    nyx_task = asyncio.create_task(_nyx_loop(app, nyx_interval))
    # MAESTRO_HOSTER_POLL=0 switches hoster lookups off entirely (also the
    # on-create/on-IP-change trigger), e.g. for tests
    app.state.hoster_poll = int(os.environ.get("MAESTRO_HOSTER_POLL", "3600"))
    hoster_task = asyncio.create_task(_hoster_loop(app, app.state.hoster_poll))
    try:
        yield
    finally:
        for t in (task, onwire_task, history_task, nyx_task, hoster_task):
            t.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await t
        app.state.store.close()


app = FastAPI(title="nym maestro", version=VERSION, lifespan=lifespan)


# Anti-DNS-rebinding: the API has no per-request auth and drives the whole fleet,
# so only serve requests whose Host header is a loopback name. A rebinding page in
# the operator's browser resolves to a public name and is rejected here, even
# though it would otherwise be same-origin to the local server.
_ALLOWED_API_HOSTS = {"127.0.0.1", "localhost", "::1"}
_API_TOKEN = (os.environ.get("MAESTRO_API_TOKEN") or "").strip()


def _request_token(request: Request) -> str:
    auth = request.headers.get("authorization") or ""
    if auth[:7].lower() == "bearer ":
        return auth[7:].strip()
    return request.query_params.get("token") or request.cookies.get("maestro_token") or ""


@app.middleware("http")
async def _guard_host(request: Request, call_next):
    # Loopback-only mode (no token configured): reject any non-loopback Host to
    # defeat DNS-rebinding. When a token IS configured the operator has opted into
    # remote access, so the token (below) is the gate instead of the Host header.
    if not _API_TOKEN:
        host = (request.headers.get("host") or "").rsplit(":", 1)[0].strip("[]")
        if host and host not in _ALLOWED_API_HOSTS:
            return JSONResponse(status_code=403, content={"error": "forbidden host"})
    return await call_next(request)


@app.middleware("http")
async def _require_token(request: Request, call_next):
    # Per-request auth, active only when MAESTRO_API_TOKEN is set (i.e. the API is
    # exposed beyond loopback). Token may arrive as `Authorization: Bearer <t>`, a
    # `?token=` query param, or the `maestro_token` cookie the dashboard stores.
    if _API_TOKEN and not hmac.compare_digest(_request_token(request).encode(), _API_TOKEN.encode()):
        return JSONResponse(status_code=401, content={"error": "unauthorized"})
    return await call_next(request)


# Keep the API's error shape as {"error": "..."} so the UI stays unchanged.
@app.exception_handler(HTTPException)
async def _http_exc(request: Request, exc: HTTPException):
    return JSONResponse(status_code=exc.status_code, content={"error": exc.detail})


@app.exception_handler(RequestValidationError)
async def _validation_exc(request: Request, exc: RequestValidationError):
    return JSONResponse(status_code=400, content={"error": "invalid request body"})


def _validate_ip(v):
    """Reject anything that isn't a bare IPv4/IPv6 address. node['ip'] flows into
    ssh argv, https URLs and a per-node known_hosts filename, so a value with '/'
    or path components must never be stored."""
    v = (v or "").strip()
    try:
        ipaddress.ip_address(v)
    except ValueError:
        raise ValueError("ip must be a valid IPv4/IPv6 address")
    return v


class NodeCreate(BaseModel):
    node_id: str
    name: str
    ip: str
    hostname: str = ""
    agent_port: int = 8484
    agent_fp: str = ""
    service_name: str = ""
    binary_path: str = ""
    notes: str = ""
    enabled: bool = True

    @field_validator("ip")
    @classmethod
    def _check_ip(cls, v):
        return _validate_ip(v)


class NodePatch(BaseModel):
    node_id: str | None = None
    name: str | None = None
    ip: str | None = None
    hostname: str | None = None
    agent_port: int | None = None
    agent_fp: str | None = None
    service_name: str | None = None
    binary_path: str | None = None
    notes: str | None = None
    enabled: bool | None = None

    @field_validator("ip")
    @classmethod
    def _check_ip(cls, v):
        return v if v is None else _validate_ip(v)


class ExecRequest(BaseModel):
    action: str
    node_ids: list[str]   # maestro uids
    params: dict = {}


class AgentUpdateRequest(BaseModel):
    node_ids: list[str]   # maestro uids
    restart: bool = False


class AgentPortRequest(BaseModel):
    node_ids: list[str]   # maestro uids
    port: int = 8484


class BackupRequest(BaseModel):
    node_ids: list[str]   # maestro uids


class Fail2banRequest(BaseModel):
    node_ids: list[str]


class Fail2banSetupRequest(BaseModel):
    node_ids: list[str]
    maxretry: int = 5
    findtime: str = "10m"
    bantime: str = "1h"
    increment: bool = True
    ignoreip: list[str] = []


class Fail2banUnbanRequest(BaseModel):
    node_id: str
    ip: str


class SshNodesRequest(BaseModel):
    node_ids: list[str]


class SshInstallRequest(BaseModel):
    node_ids: list[str]
    extra_pubkeys: list[str] = []


class SshHardenRequest(BaseModel):
    node_ids: list[str]
    password: str = "off"   # "off" disables password login, "on" re-enables


class PeersRequest(BaseModel):
    node_id: str


class ExtraBlocksRequest(BaseModel):
    node_ids: list[str]


# nym_concurrency limit bounds — mirrored agent-side (NC_LIMIT_MIN/MAX), which
# validates again before anything is written on the node.
NC_LIMIT_MIN, NC_LIMIT_MAX = 10, 10000


def _nc_check_limit(v):
    if v is None:
        return v
    if isinstance(v, bool) or not isinstance(v, int) or not (NC_LIMIT_MIN <= v <= NC_LIMIT_MAX):
        raise ValueError(f"limit must be an integer {NC_LIMIT_MIN}..{NC_LIMIT_MAX}")
    return v


class ConcurrencyRequest(BaseModel):
    node_ids: list[str]


class ConcurrencyInstallRequest(BaseModel):
    node_ids: list[str]
    limit: int | None = None      # None = keep the node's current value (default 50 on first install)

    @field_validator("limit")
    @classmethod
    def _check_limit(cls, v):
        return _nc_check_limit(v)


class ConcurrencyLimitRequest(BaseModel):
    node_ids: list[str]
    limit: int

    @field_validator("limit")
    @classmethod
    def _check_limit(cls, v):
        return _nc_check_limit(v)


class ExtraBlocksInstallRequest(BaseModel):
    # The list itself is NOT part of the request: rollout always ships the list
    # saved in maestro (blocklist.BLOCKLIST_KEY), so what the UI shows is what lands.
    node_ids: list[str]
    restart_node: bool = False


class BlocklistText(BaseModel):
    text: str

    @field_validator("text")
    @classmethod
    def _cap(cls, v):
        if len(v) > 512_000:
            raise ValueError("blocklist text too large")
        return v


class WalletQueryRequest(BaseModel):
    wallets: list[str]
    password: str
    with_usd: bool = True


class WalletRedeemRequest(BaseModel):
    wallets: list[str]
    password: str
    confirm: bool = False


class WalletSendRequest(BaseModel):
    wallets: list[str]           # send the same amount / max from each listed wallet
    password: str
    receiver: str
    amount_nym: float | None = None
    send_max: bool = False
    confirm: bool = False


class WalletAddRequest(BaseModel):
    name: str
    mnemonic: str
    password: str
    overwrite: bool = False


class WalletExportRequest(BaseModel):
    name: str
    password: str


class WalletDeleteRequest(BaseModel):
    name: str
    confirm: bool = False


class LandingRebuildRequest(BaseModel):
    include_disabled: bool = False
    allow_partial: bool = False
    dry_run: bool = False


class LandingMasterRequest(BaseModel):
    html: str

    @field_validator("html")
    @classmethod
    def _check_html(cls, v):
        # bytes, not characters — the agent's cap is on the encoded size, and a
        # page of multi-byte text would otherwise pass here and be refused by
        # all 23 agents at deploy time
        if len(v.encode("utf-8")) > LANDING_MAX_BYTES:
            raise ValueError("page is too large")
        if "</html>" not in v.lower():
            raise ValueError("that does not look like a complete HTML page")
        return v


class LandingSeedRequest(BaseModel):
    uid: str


class LandingNodesRequest(BaseModel):
    node_ids: list[str]


class LandingDeployRequest(BaseModel):
    node_ids: list[str]
    create_missing: bool = False
    force: bool = False


class LandingRevertRequest(BaseModel):
    node_ids: list[str]
    version: str | None = None


class DistroNodesRequest(BaseModel):
    node_ids: list[str]
    refresh_lists: bool = True   # apt-get update before counting pending updates


class DistroUpgradeRequest(BaseModel):
    node_ids: list[str]
    mode: str = "packages"       # packages | release
    reboot: str = "auto"         # auto | always | never
    concurrency: int = 1         # rolling window; 1 = one gateway down at a time
    backup: bool = False         # pull a complete node backup before upgrading
    confirm: bool = False


def local_agent_source():
    data = (BASE / "agent" / "agent.py").read_bytes()
    text = data.decode("utf-8")
    version = "?"
    import re as _re
    m = _re.search(r'AGENT_VERSION\s*=\s*"([^"]+)"', text)
    if m:
        version = m.group(1)
    return text, version, hashlib.sha256(data).hexdigest()


def _require_node(request: Request, uid: str) -> dict:
    n = request.app.state.store.get_node(uid)
    if not n:
        raise HTTPException(404, "no node with that id")
    return n


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    try:
        resp = HTMLResponse(INDEX_PATH.read_bytes())   # fresh each load; no app restart for UI changes
    except Exception:
        resp = HTMLResponse(INDEX_HTML)
    # When token auth is on, opening /?token=<t> once stores it as a cookie so the
    # dashboard's same-origin fetches carry it automatically thereafter.
    if _API_TOKEN:
        tok = request.query_params.get("token") or ""
        if tok and hmac.compare_digest(tok.encode(), _API_TOKEN.encode()):
            resp.set_cookie("maestro_token", tok, httponly=True, samesite="strict")
    return resp


# Favicons live next to index.html in web/. Serving both .ico and .svg kills the
# "GET /favicon.ico 404" noise and gives the browser tab the nym maestro mark.
_WEB_DIR = BASE / "web"


@app.get("/favicon.ico", include_in_schema=False)
def favicon_ico():
    p = _WEB_DIR / "favicon.ico"
    if p.exists():
        return FileResponse(p, media_type="image/x-icon")
    # fall back to the SVG if the .ico isn't present for some reason
    svg = _WEB_DIR / "favicon.svg"
    if svg.exists():
        return FileResponse(svg, media_type="image/svg+xml")
    return Response(status_code=404)


@app.get("/favicon.svg", include_in_schema=False)
def favicon_svg():
    p = _WEB_DIR / "favicon.svg"
    return FileResponse(p, media_type="image/svg+xml") if p.exists() else Response(status_code=404)


@app.get("/apple-touch-icon.png", include_in_schema=False)
@app.get("/apple-touch-icon-precomposed.png", include_in_schema=False)
def apple_touch_icon():
    p = _WEB_DIR / "apple-touch-icon.png"
    return FileResponse(p, media_type="image/png") if p.exists() else Response(status_code=404)


@app.get("/api/health")
def health():
    return {"status": "ok", "version": VERSION}


@app.get("/api/nodes")
async def list_nodes(request: Request):
    nodes = request.app.state.store.list_nodes()
    try:
        _, local_ver, local_sha = local_agent_source()
    except Exception:
        local_ver = local_sha = None
    topo = await fetch_nym_topology()
    stake = await fetch_nym_stake()
    for n in nodes:
        st = n.get("status")
        if st:
            st["agent_stale"] = bool(local_sha and st.get("agent_sha") and st["agent_sha"] != local_sha)
            st["local_agent_version"] = local_ver
            if not st.get("os"):
                # agents < 0.12.7 don't report the OS in status; fall back to
                # the last distro scan / dry run (in-memory, if one ran)
                scan = getattr(request.app.state, "distro_scan", {}).get(n["uid"])
                sos = ((scan or {}).get("res") or {}).get("os")
                if sos:
                    st["os"] = dict(sos, source="scan")
        # real hosting country from the Nym topology (by IP), for accurate map placement
        nip = _norm_ip(n.get("ip", "")) or n.get("ip", "")
        rec = topo.get(nip) or {}
        cc = _iso2(rec.get("cc"))
        if cc:
            n["cc"] = cc
        # on-chain stake + saturation (bonded host is usually the IP; fall back
        # to the advertised hostname for nodes bonded under a DNS name)
        srec = stake.get(nip) or stake.get((n.get("hostname") or "").strip().lower())
        if srec:
            n["stake"] = srec
        # Nyx account balance (ticket-redemption funds) + low-balance verdict
        n["nyx"] = nyx.annotate(n.get("nyx"))
    return nodes


# --- Telegram delegation post -------------------------------------------------
# Drafts the copy/paste community post: gateways below the saturation threshold
# are advertised as having room for new delegators, gateways at/over 100% are
# flagged so people move their stake away. Data comes from the same bonded /
# reward-params cache as the fleet table. Nothing is published anywhere — the
# draft only goes back to the dashboard for manual copy & paste.

_NUM_WORDS = ["Zero", "One", "Two", "Three", "Four", "Five", "Six", "Seven",
              "Eight", "Nine", "Ten", "Eleven", "Twelve"]


def _flag_emoji(cc):
    if not (cc and len(cc) == 2 and cc.isalpha()):
        return ""
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in cc.upper())


def _delegation_split(nodes, stake, threshold):
    """Partition enabled nodes into (under, over, no_data) by saturation %.

    under: below `threshold` % (room for delegators); over: at/over 100 %;
    no_data: enabled nodes with no bonded/stake record (never in the post).
    The country comes from the operator naming convention (name = CC + number),
    which is what the post text uses ("EXIT Gateway Finland - FI01").
    """
    under, over, no_data = [], [], []
    for n in nodes:
        if not n.get("enabled", True):
            continue
        name = (n.get("name") or "").strip()
        nip = _norm_ip(n.get("ip", "")) or n.get("ip", "")
        srec = stake.get(nip) or stake.get((n.get("hostname") or "").strip().lower()) or {}
        sat = srec.get("saturation")
        if sat is None:
            no_data.append(name)
            continue
        cc = name[:2].upper() if len(name) >= 2 and name[:2].isalpha() else ""
        country = _ISO2_TO_COUNTRY.get(cc, cc)
        # partition on the same rounded percent the post displays, so a node
        # shown as "(100% saturated)" can never appear in the has-room list
        pct = int(round(sat * 100))
        entry = {
            "name": name,
            "cc": cc,
            "flag": _flag_emoji(cc),
            "country": country,
            "description": f"EXIT Gateway {country} - {name}",
            "saturation_pct": pct,
            "identity_key": srec.get("identity_key"),
            "nym_node_id": srec.get("nym_node_id"),
        }
        if pct < threshold:
            under.append(entry)
        elif pct >= 100:
            over.append(entry)
    under.sort(key=lambda e: e["saturation_pct"])
    over.sort(key=lambda e: -e["saturation_pct"])
    return under, over, no_data


NYM_EXPLORER_NODE_URL = os.environ.get(
    "MAESTRO_NYM_EXPLORER_NODE_URL",
    "https://explorer.nym.spectredao.net/nodes/")

_TG_SUPPORT_URL = "https://t.me/hermespool"


def _explorer_url(e):
    key = e.get("identity_key")
    return (NYM_EXPLORER_NODE_URL + key) if key else None


def _delegation_message(under, sat=True, html=False):
    """Compose the post. Plain text carries the explorer URL as a bare line
    under each gateway (Telegram auto-links pasted URLs); the html variant
    links the gateway name itself and is what the dashboard's Copy button
    puts on the clipboard as text/html, so pasting into Telegram keeps the
    clickable link."""
    n = len(under)
    count = _NUM_WORDS[n] if n < len(_NUM_WORDS) else str(n)
    plural = "Gateway has" if n == 1 else "Gateways have"
    esc = html_mod.escape if html else (lambda s: s)
    paras = [
        esc("💫 Hermes Stakepool - EXIT Gateways 💫"),
        esc("Dear NYM-Community,"),
        esc("it's time to shift your delegations from over saturated nodes to "
            f"maximize your staking rewards! {count} of my well established "
            f"and reliable EXIT {plural} room for new delegators:"),
    ]
    for e in under:
        label = f"{e['flag']} {e['description']}".strip()
        tail = f" ({e['saturation_pct']}% saturated)" if sat else ""
        url = _explorer_url(e)
        if html and url:
            paras.append(f"{esc(e['flag'])} <a href=\"{esc(url)}\">"
                         f"{esc(e['description'])}</a>{esc(tail)}")
        elif html:
            paras.append(esc(label + tail))
        else:
            paras.append(label + tail + (f"\n{url}" if url else ""))
    paras.append(esc("Please consider moving your stake anytime soon!"))
    if html:
        paras.append(f'💬 Support-Chat: <a href="{_TG_SUPPORT_URL}">'
                     f"{_TG_SUPPORT_URL}</a>")
    else:
        paras.append(f"💬 Support-Chat: {_TG_SUPPORT_URL}")
    paras.append(esc("Your support is highly appreciated, don't hesitate to "
                     "reach out with any questions!"))
    paras.append(esc("Cheers Wunderbaer"))
    if html:
        return "<br><br>".join(p.replace("\n", "<br>") for p in paras)
    return "\n\n".join(paras)


@app.get("/api/delegation/draft")
async def delegation_draft(request: Request, threshold: float = 100.0,
                           sat: bool = True):
    # clamp to <= 100 so a node can never land in both lists
    threshold = max(1.0, min(threshold, 100.0))
    nodes = request.app.state.store.list_nodes()
    stake = await fetch_nym_stake()
    under, over, no_data = _delegation_split(nodes, stake, threshold)
    for e in under:
        e["explorer_url"] = _explorer_url(e)
    return {
        "threshold": threshold,
        "under": under,
        "over": over,
        "no_data": no_data,
        "message": _delegation_message(under, sat=sat),
        "message_html": _delegation_message(under, sat=sat, html=True),
    }


@app.get("/api/throughput")
def throughput_series(request: Request, hours: float = 24.0, buckets: int = 96):
    buckets = max(12, min(buckets, 480))
    hours = max(0.5, min(hours, 168.0))
    return request.app.state.store.throughput_series(hours=hours, buckets=buckets)


@app.get("/api/throughput/avg")
def throughput_average(request: Request, hours: float = 24.0):
    # fleet average throughput over the window, split by device (nymwg/nymtun0)
    hours = max(0.5, min(hours, 168.0))
    return request.app.state.store.throughput_avg(hours=hours)


@app.get("/api/traffic/window")
def traffic_window(request: Request, hours: float = 24.0):
    # REAL windowed traffic from cumulative-counter snapshots (no projection)
    hours = max(0.5, min(hours, 168.0))
    return request.app.state.store.traffic_window(hours=hours)


@app.get("/api/traffic/daily")
def traffic_daily(request: Request, days: int = 30):
    # per-LOCAL-calendar-day REAL traffic from counter snapshots (last row = today, partial)
    days = max(1, min(days, 60))
    return request.app.state.store.traffic_daily(days=days)


@app.get("/api/onwire/avg")
def onwire_average(request: Request, hours: float = 24.0):
    # fleet average ON-WIRE throughput (bits/s), split wg / mix
    hours = max(0.5, min(hours, 168.0))
    return request.app.state.store.onwire_avg(hours=hours)


# --- Abuse replies ------------------------------------------------------------
# Consistent answers to abuse reports. Drafting extracts the case id + reported
# IP from the pasted report, then reuses the most recent stored reply of the
# same complainant (case id swapped) so e.g. Paramount always gets the identical
# reasoning; only with no prior case does the (editable) template render fresh.
# Nothing is sent anywhere — replies are copy/paste, cases are stored locally.

_ABUSE_TEMPLATE_KEY = "abuse_reply_template"


class AbuseDraftRequest(BaseModel):
    report_text: str = ""
    case_id: str = ""       # optional override of the extracted id
    complainant: str = ""   # optional override of the detected complainant
    provider: str = ""      # optional override of the detected provider/addressee


class AbuseCaseCreate(BaseModel):
    case_id: str = ""
    complainant: str = ""
    provider: str = ""
    node_name: str = ""
    ip: str = ""
    report_text: str = ""
    reply_text: str = ""
    notes: str = ""
    no_reuse: bool = False  # incident-specific reply: never reused for a draft


class AbuseCasePatch(BaseModel):
    case_id: str | None = None
    no_reuse: bool | None = None


class AbuseTemplatePut(BaseModel):
    template: str = ""      # empty = reset to the built-in default


@app.get("/api/abuse/template")
def abuse_get_template(request: Request):
    stored = request.app.state.store.get_config(_ABUSE_TEMPLATE_KEY)
    return {"template": stored or abuse.DEFAULT_TEMPLATE,
            "is_default": not stored}


@app.put("/api/abuse/template")
def abuse_put_template(body: AbuseTemplatePut, request: Request):
    t = body.template.strip()
    request.app.state.store.set_config(_ABUSE_TEMPLATE_KEY, t or None)
    return {"template": t or abuse.DEFAULT_TEMPLATE, "is_default": not t}


@app.post("/api/abuse/draft")
def abuse_draft(body: AbuseDraftRequest, request: Request):
    store = request.app.state.store
    text = body.report_text
    case_id = body.case_id.strip() or abuse.extract_case_id(text)
    ips = abuse.extract_ips(text)
    # match a reported IP against the fleet registry -> node name + our own ip
    node_name, matched_ip, node_url = "", "", ""
    fleet = {n["ip"]: n for n in store.list_nodes()}
    for ip in ips:
        if ip in fleet:
            node_name, matched_ip = fleet[ip]["name"], ip
            node_url = abuse.node_notice_url(fleet[ip].get("hostname"))
            break
    complainant = body.complainant.strip() or abuse.guess_complainant(
        text, store.abuse_distinct("complainant"))
    # `latest` only supplies the provider; the reply comes from the newest case
    # that is not flagged no_reuse (none left => template)
    latest = store.abuse_latest_for(complainant) if complainant else None
    prior = store.abuse_latest_for(complainant, reusable_only=True) if complainant else None
    # addressee = the hoster that forwarded the report ("Dear ATW,"):
    # explicit override > name found in the report > the complainant's last case
    provider = (body.provider.strip()
                or abuse.guess_provider(text, store.abuse_distinct("provider"))
                or (latest or {}).get("provider", ""))
    new_ip = matched_ip or (ips[0] if ips else "")
    reply, reused = "", False
    if prior and prior.get("reply_text"):
        reply = abuse.swap_case_id(prior["reply_text"], prior.get("case_id", ""), case_id)
        reply = abuse.swap_salutation(reply, provider)
        # the stored reply names ITS case's server — retarget to this report's
        for old_ip in abuse.prior_ips(prior):
            reply = abuse.swap_ip(reply, old_ip, new_ip)
        prior_node = next((n for n in fleet.values()
                           if prior.get("node_name") and n["name"] == prior["node_name"]), None)
        if prior_node:
            reply = abuse.swap_node_url(
                reply, abuse.node_notice_url(prior_node.get("hostname")), node_url)
        # the technical controls always come from abuse.MEASURES, never from the
        # stored reply — a reply without control bullets is not reused at all
        reply, reused = abuse.refresh_measures(reply)
    prior_label = (prior.get("case_id") or "#" + str(prior["id"])) if prior else ""
    if reused:
        source = f"reused reply of case {prior_label} ({complainant}), current measures"
    else:
        template = store.get_config(_ABUSE_TEMPLATE_KEY) or abuse.DEFAULT_TEMPLATE
        reply = abuse.render_reply(template, case_id, new_ip,
                                   addressee=provider, node_url=node_url)
        reply, has_measures = abuse.refresh_measures(reply)
        if prior and prior.get("reply_text"):
            source = (f"generated from template (reply of case {prior_label} "
                      "lists no technical measures)")
        elif latest and not prior:
            source = ("generated from template (prior replies to this complainant "
                      "are marked don't reuse)")
        elif complainant:
            source = "generated from template (no prior case for this complainant)"
        else:
            source = "generated from template"
        if not has_measures:
            source += " — WARNING: template lists no technical measures"
    return {"case_id": case_id, "ips": ips, "node_name": node_name,
            "node_url": node_url,
            "ip": matched_ip or (ips[0] if ips else ""),
            "complainant": complainant, "provider": provider,
            "reply": reply, "source": source,
            "prior_id": prior["id"] if reused else None}


@app.get("/api/abuse/cases")
def abuse_list_cases(request: Request, q: str = ""):
    store = request.app.state.store
    return {"cases": store.abuse_list(q=q.strip() or None),
            "complainants": store.abuse_distinct("complainant"),
            "providers": store.abuse_distinct("provider")}


@app.post("/api/abuse/cases", status_code=201)
def abuse_create_case(body: AbuseCaseCreate, request: Request):
    if not body.reply_text.strip():
        raise HTTPException(400, "reply_text is required")
    if not body.complainant.strip():
        raise HTTPException(400, "complainant is required")
    store = request.app.state.store
    pk = store.abuse_create(body.model_dump())
    store.audit("ui", "abuse_case_create", None, None,
                json.dumps({"id": pk, "case_id": body.case_id,
                            "complainant": body.complainant}))
    return store.abuse_get(pk)


@app.get("/api/abuse/cases/{case_pk}")
def abuse_get_case(case_pk: int, request: Request):
    c = request.app.state.store.abuse_get(case_pk)
    if c is None:
        raise HTTPException(404, "no case with that id")
    return c


@app.patch("/api/abuse/cases/{case_pk}")
def abuse_patch_case(case_pk: int, body: AbuseCasePatch, request: Request):
    store = request.app.state.store
    fields = body.model_dump(exclude_none=True)
    if not fields:
        raise HTTPException(400, "nothing to change")
    if not store.abuse_update(case_pk, **fields):
        raise HTTPException(404, "no case with that id")
    store.audit("ui", "abuse_case_update", None, None, json.dumps({"id": case_pk, **fields}))
    return store.abuse_get(case_pk)


@app.delete("/api/abuse/cases/{case_pk}", status_code=204)
def abuse_delete_case(case_pk: int, request: Request):
    store = request.app.state.store
    if not store.abuse_delete(case_pk):
        raise HTTPException(404, "no case with that id")
    store.audit("ui", "abuse_case_delete", None, None, json.dumps({"id": case_pk}))
    return Response(status_code=204)


@app.get("/api/nodes/{uid}")
def get_node(uid: str, request: Request):
    v = request.app.state.store.get_node(uid)
    if v is None:
        raise HTTPException(404, "no node with that id")
    return v


@app.post("/api/nodes", status_code=201)
def create_node(n: NodeCreate, request: Request, background: BackgroundTasks):
    node_id, name, ip = n.node_id.strip(), n.name.strip(), n.ip.strip()
    if not (node_id and name and ip):
        raise HTTPException(400, "node_id, name and ip are required")
    data = n.model_dump()
    data.update(
        node_id=node_id, name=name, ip=ip,
        hostname=n.hostname.strip(), notes=n.notes.strip(),
        service_name=n.service_name.strip(), binary_path=n.binary_path.strip(),
        agent_fp=n.agent_fp.strip(),
    )
    try:
        uid = request.app.state.store.create_node(data)
    except Conflict as e:
        raise HTTPException(409, str(e))
    background.add_task(_hoster_on_change, request.app)   # look up the new node's hoster
    return request.app.state.store.get_node(uid)


@app.patch("/api/nodes/{uid}")
def update_node(uid: str, patch: NodePatch, request: Request, background: BackgroundTasks):
    fields = patch.model_dump(exclude_unset=True)
    for k in ("hostname", "agent_fp", "service_name", "binary_path", "notes"):
        if k in fields and isinstance(fields[k], str):
            fields[k] = fields[k].strip() or None
    for k in ("name", "ip", "node_id"):
        if k in fields and isinstance(fields[k], str):
            fields[k] = fields[k].strip()
    try:
        ok = request.app.state.store.update_node(uid, fields)
    except Conflict as e:
        raise HTTPException(409, str(e))
    if not ok:
        raise HTTPException(404, "no node with that id")
    if "ip" in fields:
        background.add_task(_hoster_on_change, request.app)   # moved node: re-resolve hoster
    return request.app.state.store.get_node(uid)


@app.delete("/api/nodes/{uid}", status_code=204)
def delete_node(uid: str, request: Request):
    if not request.app.state.store.delete_node(uid):
        raise HTTPException(404, "no node with that id")
    return Response(status_code=204)


@app.post("/api/refresh")
async def refresh(request: Request):
    if not request.app.state.pki.ready():
        raise HTTPException(400, "PKI not initialised — run: python pki.py init")
    return await poll_all(request.app)


@app.post("/api/hoster/refresh")
async def hoster_refresh(request: Request):
    """Look up the hoster of every node now (normally only new/moved/stale ones,
    on MAESTRO_HOSTER_POLL, default hourly)."""
    return await refresh_hosters(request.app, force=True)


@app.post("/api/nyx/refresh")
async def nyx_refresh(request: Request):
    """Re-read every node's Nyx address (node HTTP API) and balance (Nyx LCD)
    now. Normally runs on a timer (MAESTRO_NYX_POLL, default 15 min). Needs no
    PKI: neither source is behind mTLS."""
    return await refresh_nyx_all(request.app)


@app.post("/api/history/sync")
async def history_sync(request: Request):
    """Force an immediate on-agent history backfill for all nodes. Normally runs on
    a timer (MAESTRO_HISTORY_POLL, default 5 min); this triggers it on demand, e.g.
    right after starting the orchestrator so the chart catches up without waiting."""
    if not request.app.state.pki.ready():
        raise HTTPException(400, "PKI not initialised — run: python pki.py init")
    return await sync_history_all(request.app)


def _require_pki(request: Request):
    if not request.app.state.pki.ready():
        raise HTTPException(400, "PKI not initialised — run: python pki.py init")


@app.get("/api/nodes/{uid}/service-file")
async def service_file(uid: str, request: Request):
    node = _require_node(request, uid)
    _require_pki(request)
    try:
        return await agent_exec(request.app, node, "service_file", timeout=15)
    except Exception as e:
        raise HTTPException(502, f"agent unreachable: {e}")


@app.get("/api/nodes/{uid}/execstart")
async def node_execstart(uid: str, request: Request):
    node = _require_node(request, uid)
    _require_pki(request)
    try:
        return await agent_exec(request.app, node, "get_execstart", timeout=15)
    except Exception as e:
        raise HTTPException(502, f"agent unreachable: {e}")


@app.post("/api/exec")
async def exec_action(payload: ExecRequest, request: Request):
    app_ = request.app
    if payload.action not in ALLOWED_EXEC:
        raise HTTPException(400, f"action not allowed: {payload.action}")
    _require_pki(request)

    store = app_.state.store
    nodes = [n for n in (store.get_node(i) for i in payload.node_ids) if n]
    if not nodes:
        raise HTTPException(400, "no valid target nodes")

    job_id = uuid.uuid4().hex
    store.record_job(job_id, payload.action, json.dumps(payload.params), len(nodes))

    async def run_one(node):
        try:
            # agent-side restarts poll 150s normally and up to 420s while systemd
            # is still tearing the old nym-node down (exit gateways with ~15k
            # WireGuard peers block in the kernel for minutes, SIGKILL included);
            # upgrade worst case stacks download + NTM run + that restart
            timeout = 900 if payload.action == "upgrade" else 480
            res = await agent_exec(app_, node, payload.action, payload.params, timeout=timeout)
            ok = bool(res.get("ok", True))
        except Exception as e:
            res, ok = {"ok": False, "error": str(e)}, False
        store.record_target(job_id, node["uid"],
                            "done" if ok else "failed", None, json.dumps(res))
        store.audit("ui", payload.action, job_id, node["uid"], json.dumps(res))
        return {"uid": node["uid"], "node_id": node["node_id"], "name": node["name"], "ok": ok, "result": res}

    results = await asyncio.gather(*[run_one(n) for n in nodes])
    ok_count = sum(1 for r in results if r["ok"])
    status = "done" if ok_count == len(results) else ("failed" if ok_count == 0 else "partial")
    store.finish_job(job_id, status)

    await repoll_nodes(app_, nodes)
    return {"job_id": job_id, "status": status, "results": results}


# The agent generates backup names to a fixed pattern and validates them on its
# side; the orchestrator re-validates the name it gets back before using it as a
# local write path, so a compromised node cannot traverse out of BACKUPS.
_BACKUP_NAME_RE = re.compile(r"^nym-backup_[A-Za-z0-9._-]+_\d{8}_\d{6}\.tar\.gz$")


def _safe_backup_name(name: str) -> bool:
    return bool(name) and os.path.basename(name) == name and bool(_BACKUP_NAME_RE.match(name))


async def _backup_node(app_, node):
    """One node's complete backup: the agent stops the service, tars the data
    dir and restarts; we stream the archive into BACKUPS, verify its sha256 and
    remove the staged copy on the node. Returns the result dict with `ok` set —
    shared by /api/backup and the distro job's pre-upgrade backup."""
    # stop + restart may each poll up to 420s on a slow WireGuard teardown,
    # plus the tar itself
    res = await agent_exec(app_, node, "backup", timeout=1500)
    ok = bool(res.get("ok"))
    if ok:
        fname = res.get("filename") or ""
        dest = BACKUPS / fname
        if not _safe_backup_name(fname) or dest.resolve().parent != BACKUPS.resolve():
            ok = False
            res["error"] = "agent returned an unsafe backup filename"
        else:
            got = await download_backup(app_, node, fname, dest)
            if got != res.get("sha256"):
                ok = False
                res["error"] = "sha256 mismatch after download"
                with contextlib.suppress(Exception):
                    dest.unlink()
            else:
                res["saved_path"] = wallet.display_path(dest)
                res["local_size"] = dest.stat().st_size
                with contextlib.suppress(Exception):
                    await agent_exec(app_, node, "backup_cleanup",
                                     {"name": fname}, timeout=30)
    res["ok"] = ok
    return res


@app.post("/api/backup")
async def backup(payload: BackupRequest, request: Request):
    app_ = request.app
    _require_pki(request)
    store = app_.state.store
    nodes = [n for n in (store.get_node(i) for i in payload.node_ids) if n]
    if not nodes:
        raise HTTPException(400, "no valid target nodes")

    BACKUPS.mkdir(parents=True, exist_ok=True)
    job_id = uuid.uuid4().hex
    store.record_job(job_id, "backup", json.dumps({"nodes": len(nodes)}), len(nodes))

    results = []
    for node in nodes:  # sequential: only one node is stopped at a time
        try:
            res = await _backup_node(app_, node)
            ok = bool(res.get("ok"))
        except Exception as e:
            res, ok = {"ok": False, "error": str(e)}, False
        store.record_target(job_id, node["uid"], "done" if ok else "failed", None, json.dumps(res))
        store.audit("ui", "backup", job_id, node["uid"], json.dumps(res))
        results.append({"uid": node["uid"], "node_id": node["node_id"],
                        "name": node["name"], "ok": ok, "result": res})

    ok_count = sum(1 for r in results if r["ok"])
    status = "done" if ok_count == len(results) else ("failed" if ok_count == 0 else "partial")
    store.finish_job(job_id, status)
    return {"job_id": job_id, "status": status, "results": results}


async def _f2b_fanout(app_, store, nodes, action, params, timeout, label):
    async def one(node):
        try:
            res = await agent_exec(app_, node, action, params, timeout=timeout)
            ok = bool(res.get("ok", True))
        except Exception as e:
            res, ok = {"ok": False, "error": str(e)}, False
        store.audit("ui", label, None, node["uid"], json.dumps(res))
        return {"uid": node["uid"], "node_id": node["node_id"], "name": node["name"],
                "ok": ok, "result": res}
    return await asyncio.gather(*[one(n) for n in nodes])


@app.post("/api/fail2ban/status")
async def fail2ban_status(payload: Fail2banRequest, request: Request):
    app_ = request.app
    _require_pki(request)
    store = app_.state.store
    nodes = [n for n in (store.get_node(i) for i in payload.node_ids) if n]
    if not nodes:
        raise HTTPException(400, "no valid target nodes")
    results = await _f2b_fanout(app_, store, nodes, "fail2ban_status", {}, 20, "fail2ban_status")
    return {"results": results}


@app.post("/api/fail2ban/setup")
async def fail2ban_setup(payload: Fail2banSetupRequest, request: Request):
    app_ = request.app
    _require_pki(request)
    store = app_.state.store
    nodes = [n for n in (store.get_node(i) for i in payload.node_ids) if n]
    if not nodes:
        raise HTTPException(400, "no valid target nodes")
    params = {"maxretry": payload.maxretry, "findtime": payload.findtime,
              "bantime": payload.bantime, "increment": payload.increment,
              "ignoreip": payload.ignoreip}
    job_id = uuid.uuid4().hex
    store.record_job(job_id, "fail2ban_setup", json.dumps({"nodes": len(nodes)}), len(nodes))
    results = await _f2b_fanout(app_, store, nodes, "fail2ban_setup", params, 360, "fail2ban_setup")
    for r in results:
        store.record_target(job_id, r["uid"], "done" if r["ok"] else "failed", None, json.dumps(r["result"]))
    ok_count = sum(1 for r in results if r["ok"])
    status = "done" if ok_count == len(results) else ("failed" if ok_count == 0 else "partial")
    store.finish_job(job_id, status)
    return {"job_id": job_id, "status": status, "results": results}


@app.post("/api/fail2ban/unban")
async def fail2ban_unban(payload: Fail2banUnbanRequest, request: Request):
    app_ = request.app
    _require_pki(request)
    node = app_.state.store.get_node(payload.node_id)
    if not node:
        raise HTTPException(404, "no node with that id")
    try:
        res = await agent_exec(app_, node, "fail2ban_unban", {"ip": payload.ip}, timeout=20)
    except Exception as e:
        res = {"ok": False, "error": str(e)}
    app_.state.store.audit("ui", "fail2ban_unban", None, node["uid"], json.dumps(res))
    return res


def _eb_targets(request: Request, node_ids):
    _require_pki(request)
    store = request.app.state.store
    nodes = [n for n in (store.get_node(i) for i in node_ids) if n]
    if not nodes:
        raise HTTPException(400, "no valid target nodes")
    return store, nodes


@app.post("/api/extra-blocks/status")
async def extra_blocks_status(payload: ExtraBlocksRequest, request: Request):
    store, nodes = _eb_targets(request, payload.node_ids)
    results = await _f2b_fanout(request.app, store, nodes, "extra_blocks_status", {}, 25,
                                "extra_blocks_status")
    return {"results": results}


# ------------------------------------------------------------------ blocklist
# maestro is the source of truth for the destination blocklist (no GitHub fetch).
# Seeded once from the repo's blocklist.txt, then edited in the UI.
EB_MIN_AGENT = "0.12.9"     # first agent that takes `entries` and marks nym_block


def _blocklist_text(store) -> str:
    text = store.get_config(blocklist.BLOCKLIST_KEY)
    if text is None:
        try:
            text = (BASE / "blocklist.txt").read_text(encoding="utf-8")
        except Exception:
            text = ""
        store.set_config(blocklist.BLOCKLIST_KEY, text)   # seed once, then it's ours
    return text


def _vtuple(v):
    try:
        return tuple(int(x) for x in str(v).split(".")[:3])
    except (TypeError, ValueError):
        return (0,)


@app.get("/api/blocklist")
def blocklist_get(request: Request):
    text = _blocklist_text(request.app.state.store)
    return dict(blocklist.summary(text), text=text)


@app.post("/api/blocklist/check")
def blocklist_check(payload: BlocklistText):
    """Validate without saving (live marking in the editor)."""
    return blocklist.summary(payload.text)


@app.put("/api/blocklist")
def blocklist_put(payload: BlocklistText, request: Request):
    s = blocklist.summary(payload.text)
    if s["errors"]:
        # reject the whole save: a half-applied list is worse than none
        return JSONResponse(status_code=400, content=dict(
            s, error=f"{len(s['errors'])} invalid line(s) — nothing saved"))
    request.app.state.store.set_config(blocklist.BLOCKLIST_KEY, payload.text)
    request.app.state.store.audit("ui", "blocklist_save", None, None,
                                  json.dumps({"count": s["count"], "sha": s["sha"]}))
    return dict(s, text=payload.text)


@app.post("/api/extra-blocks/install")
async def extra_blocks_install(payload: ExtraBlocksInstallRequest, request: Request):
    store, nodes = _eb_targets(request, payload.node_ids)
    bl = blocklist.summary(_blocklist_text(store))
    if bl["errors"]:
        raise HTTPException(400, "saved blocklist has invalid lines — fix and save it first")
    # an older agent would ignore `entries` and fall back to its GitHub URL, so
    # never send it there: skip with an actionable message instead
    old = [n for n in nodes
           if _vtuple((n.get("status") or {}).get("agent_version")) < _vtuple(EB_MIN_AGENT)]
    nodes = [n for n in nodes if n not in old]
    skipped = [{"uid": n["uid"], "node_id": n["node_id"], "name": n["name"], "ok": False,
                "result": {"ok": False, "error": f"agent {((n.get('status') or {}).get('agent_version') or '?')}"
                                                 f" is too old for the maestro blocklist (needs {EB_MIN_AGENT})"
                                                 " — run Update agent first"}}
               for n in old]
    if not nodes:
        return {"job_id": None, "status": "failed", "results": skipped, "list_sha": bl["sha"]}
    params = {"restart_node": payload.restart_node, "entries": bl["entries"]}
    # a restart polls up to 150s for nym-node, then waits for the oneshot to
    # re-apply (75s + 90s nudge + 45s), so give the full chain room
    timeout = 420 if payload.restart_node else 120
    job_id = uuid.uuid4().hex
    store.record_job(job_id, "extra_blocks_install",
                     json.dumps({"nodes": len(nodes), "restart": payload.restart_node,
                                 "entries": bl["count"], "list_sha": bl["sha"]}), len(nodes))
    results = await _f2b_fanout(request.app, store, nodes, "extra_blocks_install", params,
                                timeout, "extra_blocks_install")
    for r in results:
        store.record_target(job_id, r["uid"], "done" if r["ok"] else "failed", None,
                            json.dumps(r["result"]))
    ok_count = sum(1 for r in results if r["ok"])
    status = "done" if ok_count == len(results) and not skipped else (
        "failed" if ok_count == 0 else "partial")
    store.finish_job(job_id, status)
    # refresh the fleet column promptly after a change
    await repoll_nodes(request.app, nodes)
    return {"job_id": job_id, "status": status, "results": list(results) + skipped,
            "list_sha": bl["sha"]}


@app.post("/api/extra-blocks/upgrade")
async def extra_blocks_upgrade(payload: ExtraBlocksRequest, request: Request):
    _require_pki(request)
    store = request.app.state.store
    nodes = store.get_nodes_by_ids(payload.node_ids)
    results = await _f2b_fanout(request.app, store, nodes, "extra_blocks_upgrade", {}, 60,
                                "extra_blocks_upgrade")
    return {"results": results}


@app.post("/api/extra-blocks/verify")
async def extra_blocks_verify(payload: ExtraBlocksRequest, request: Request):
    store, nodes = _eb_targets(request, payload.node_ids)
    results = await _f2b_fanout(request.app, store, nodes, "extra_blocks_verify", {}, 40,
                                "extra_blocks_verify")
    await repoll_nodes(request.app, nodes)
    return {"results": results}


@app.post("/api/extra-blocks/remove")
async def extra_blocks_remove(payload: ExtraBlocksRequest, request: Request):
    store, nodes = _eb_targets(request, payload.node_ids)
    results = await _f2b_fanout(request.app, store, nodes, "extra_blocks_remove", {}, 60,
                                "extra_blocks_remove")
    await repoll_nodes(request.app, nodes)
    return {"results": results}


@app.post("/api/extra-blocks/restart-service")
async def extra_blocks_restart_service(payload: ExtraBlocksRequest, request: Request):
    store, nodes = _eb_targets(request, payload.node_ids)
    results = await _f2b_fanout(request.app, store, nodes, "extra_blocks_restart_service", {},
                                120, "extra_blocks_restart_service")
    await repoll_nodes(request.app, nodes)
    return {"results": results}


# ------------------------------------------------------------- nym_concurrency
# Per-client concurrent-connection cap on high ports (anti-BitTorrent). Agent
# actions concurrency_* (agent >= 0.12.8). Exit gateways only: the rule needs
# clearnet exit traffic, so other nodes are skipped (landing.is_exit_gateway —
# the node's own report wins).

def _nc_targets(request: Request, node_ids, exits_only=True):
    _require_pki(request)
    store = request.app.state.store
    nodes = [n for n in (store.get_node(i) for i in node_ids) if n]
    if not nodes:
        raise HTTPException(400, "no valid target nodes")
    if not exits_only:            # status/verify/remove: also clean up a misplaced install
        return store, nodes, []
    exits = [n for n in nodes if landing.is_exit_gateway(n)]
    skipped = [{"uid": n["uid"], "node_id": n["node_id"], "name": n["name"], "ok": False,
                "result": {"ok": False, "kind": "concurrency", "skipped": True,
                           "error": "not an exit gateway — skipped"}}
               for n in nodes if not landing.is_exit_gateway(n)]
    return store, exits, skipped


async def _nc_fanout(app_, store, nodes, action, params, timeout, label):
    """Like _f2b_fanout, but surfaces the agent's own error (httpx drops the body)
    and maps an old agent's 'unknown action' to an actionable message."""
    async def one(node):
        try:
            res = await agent_exec(app_, node, action, params, timeout=timeout)
            ok = bool(res.get("ok", True))
        except Exception as e:
            msg = str(e)
            resp = getattr(e, "response", None)
            if resp is not None:
                try:
                    msg = ((resp.json() or {}).get("error") or "").strip() or msg
                except Exception:
                    pass
            if "unknown action" in msg:
                msg = ("this node's agent is too old for nym_concurrency (needs 0.12.8) — "
                       "push the current agent to it first with Update agent")
            res, ok = {"ok": False, "error": msg}, False
        if isinstance(res, dict):
            res.setdefault("kind", "concurrency")
        store.audit("ui", label, None, node["uid"], json.dumps(res))
        return {"uid": node["uid"], "node_id": node["node_id"], "name": node["name"],
                "ok": ok, "result": res}
    return list(await asyncio.gather(*[one(n) for n in nodes]))


async def _nc_job(request, payload, action, params, timeout, record=True, exits_only=True):
    store, nodes, skipped = _nc_targets(request, payload.node_ids, exits_only)
    job_id = None
    if record and nodes:
        job_id = uuid.uuid4().hex
        store.record_job(job_id, action, json.dumps({"nodes": len(nodes), **params}), len(nodes))
    results = await _nc_fanout(request.app, store, nodes, action, params, timeout, action) if nodes else []
    if job_id:
        for r in results:
            store.record_target(job_id, r["uid"], "done" if r["ok"] else "failed", None,
                                json.dumps(r["result"]))
        ok_count = sum(1 for r in results if r["ok"])
        store.finish_job(job_id, "done" if ok_count == len(results)
                         else ("failed" if ok_count == 0 else "partial"))
    if nodes and action != "concurrency_status":
        await repoll_nodes(request.app, nodes)   # refresh the fleet column promptly
    return {"job_id": job_id, "results": results + skipped}


@app.post("/api/concurrency/status")
async def concurrency_status(payload: ConcurrencyRequest, request: Request):
    return await _nc_job(request, payload, "concurrency_status", {}, 25, record=False,
                         exits_only=False)


@app.post("/api/concurrency/install")
async def concurrency_install(payload: ConcurrencyInstallRequest, request: Request):
    params = {"limit": payload.limit} if payload.limit is not None else {}
    # ExecStartPre sleeps 10s, the agent's restart waits up to 90s
    return await _nc_job(request, payload, "concurrency_install", params, 150)


@app.post("/api/concurrency/limit")
async def concurrency_limit(payload: ConcurrencyLimitRequest, request: Request):
    return await _nc_job(request, payload, "concurrency_set_limit", {"limit": payload.limit}, 150)


@app.post("/api/concurrency/restart")
async def concurrency_restart(payload: ConcurrencyRequest, request: Request):
    return await _nc_job(request, payload, "concurrency_restart", {}, 150, record=False)


@app.post("/api/concurrency/verify")
async def concurrency_verify(payload: ConcurrencyRequest, request: Request):
    return await _nc_job(request, payload, "concurrency_verify", {}, 40, record=False,
                         exits_only=False)


@app.post("/api/concurrency/remove")
async def concurrency_remove(payload: ConcurrencyRequest, request: Request):
    return await _nc_job(request, payload, "concurrency_remove", {}, 120, exits_only=False)


# ------------------------------------------------------------------ landing page
# Two deliberately separate steps. Rebuild regenerates the master locally and
# changes nothing public; Deploy pushes the reviewed file to the nodes. Keeping
# them apart means a failed deploy can be retried without regenerating, and a
# rebuild can be inspected before anything is published.
def landing_master_html():
    """The master page, or None until one has been seeded."""
    try:
        return LANDING_MASTER.read_text(encoding="utf-8")
    except Exception:
        return None


def local_landing_source():
    """Read the rendered page that gets pushed to the nodes over mTLS.
    Returns (text, sha256, version)."""
    data = LANDING_SERVE.read_bytes()
    text = data.decode("utf-8")
    return text, hashlib.sha256(data).hexdigest(), landing.extract_version(text)


def _landing_summary():
    """What the modal needs to describe the current state of the master."""
    html = landing_master_html()
    if html is None:
        return {"has_master": False, "has_serve_copy": False,
                "note": "No master page yet. Seed one from a node, or paste the "
                        "current index.html."}
    man = landing.extract_manifest(html) or {}
    try:
        mtime = int(LANDING_MASTER.stat().st_mtime)
    except OSError:
        mtime = None
    out = {
        "has_master": True,
        "master_bytes": len(html.encode("utf-8")),
        "master_mtime": mtime,
        "version": landing.extract_version(html),
        "generated": man.get("generated"),
        "count": man.get("count"),
        "has_markers": landing.START in html and landing.END in html,
        "has_serve_copy": LANDING_SERVE.exists(),
    }
    if out["has_serve_copy"]:
        try:
            _, sha, ver = local_landing_source()
            out["serve_sha256"] = sha
            out["serve_version"] = ver
        except Exception as e:
            out["has_serve_copy"] = False
            out["note"] = f"deploy copy unreadable: {e}"
    return out


@app.get("/api/landing/status")
def landing_status(request: Request):
    return _landing_summary()


@app.get("/api/landing/preview", response_class=HTMLResponse)
def landing_preview(request: Request):
    """The master page itself, for previewing before a deploy.

    Served sandboxed. The master is not our own markup — it is seeded from a
    node over the network or pasted in — and this origin holds the dashboard's
    session cookie, so without the sandbox any script in the previewed page
    could drive the maestro API. `sandbox allow-scripts` (deliberately without
    allow-same-origin) puts it in an opaque origin, so the page's own view
    toggle still works but it can reach nothing of ours.
    """
    html = landing_master_html()
    if html is None:
        raise HTTPException(404, "no master page yet")
    return HTMLResponse(html, headers={
        "Content-Security-Policy": "sandbox allow-scripts",
        "X-Content-Type-Options": "nosniff",
    })


@app.post("/api/landing/master")
def landing_set_master(payload: LandingMasterRequest, request: Request):
    """Seed or replace the master from pasted HTML."""
    landing.atomic_write(LANDING_MASTER, payload.html)
    request.app.state.store.audit(
        "ui", "landing_master", None, None,
        json.dumps({"source": "paste", "bytes": len(payload.html.encode("utf-8"))}))
    return _landing_summary()


@app.post("/api/landing/master/fetch")
async def landing_fetch_master(payload: LandingSeedRequest, request: Request):
    """Seed the master from what a node currently serves.

    This is the one-time conversion path: the live page still carries the old
    hand-written node section, and the first rebuild replaces it with the markers.
    """
    node = _require_node(request, payload.uid)
    host = (node.get("hostname") or "").strip()
    if not host:
        raise HTTPException(400, "that node has no hostname to fetch from")
    url = f"https://{host}/"
    try:
        async with httpx.AsyncClient(timeout=20.0, follow_redirects=True) as client:
            r = await client.get(url, headers={"Accept": "text/html"})
            r.raise_for_status()
            html = r.text
    except Exception as e:
        raise HTTPException(502, f"could not fetch {url}: {e}")
    if "</html>" not in html.lower():
        raise HTTPException(502, f"{url} did not return a complete HTML page")
    landing.atomic_write(LANDING_MASTER, html)
    request.app.state.store.audit(
        "ui", "landing_master", None, node["uid"],
        json.dumps({"source": url, "bytes": len(html.encode("utf-8"))}))
    return dict(_landing_summary(), source=url)


@app.post("/api/landing/rebuild")
async def landing_rebuild(payload: LandingRebuildRequest, request: Request):
    """Regenerate the node block inside the master. Publishes nothing.

    Returns {"ok": false, ...} rather than an HTTP error for the states an
    operator can act on (no master yet, a node with a broken IP/hostname), so the
    modal can list the offending nodes instead of showing a bare error string.
    """
    master = landing_master_html()
    if master is None:
        return {"ok": False, "error": "No master page yet — seed one first.",
                "details": [], "status": _landing_summary()}

    nodes = await list_nodes(request)
    try:
        res = landing.build(nodes, master,
                            include_disabled=payload.include_disabled,
                            allow_partial=payload.allow_partial)
    except landing.LandingError as e:
        return {"ok": False, "error": e.message, "details": e.details,
                "status": _landing_summary()}

    out = {
        "ok": True,
        "dry_run": payload.dry_run,
        "version": res["version"],
        "generated": res["generated"],
        "counts": res["counts"],
        "diff": res["diff"],
        "splice_mode": res["splice_mode"],
        "warnings": res["warnings"],
        "excluded": res["excluded"],
        "ips": [r["ip"] for r in res["records"]],
    }
    if payload.dry_run:
        out["status"] = _landing_summary()
        return out

    # Persist the master and the copy the deploy step ships. Nothing public has
    # changed yet — the nodes still serve the previous page until Deploy runs.
    landing.atomic_write(LANDING_MASTER, res["html"])
    landing.atomic_write(LANDING_SERVE, res["html"])
    sha = hashlib.sha256(res["html"].encode("utf-8")).hexdigest()
    landing.atomic_write(str(LANDING_SERVE) + ".sha256", sha + "  index.html\n")
    request.app.state.store.audit(
        "ui", "landing_rebuild", None, None,
        json.dumps({"version": res["version"], "sha256": sha,
                    "counts": res["counts"], "diff": res["diff"],
                    "splice_mode": res["splice_mode"]}))
    out["sha256"] = sha
    out["status"] = _landing_summary()
    return out


async def _landing_fanout(app_, store, nodes, action, params, timeout, label):
    """Like _f2b_fanout, but each node gets its own hostname in params — the page
    path is /var/www/<that node's hostname>/index.html."""
    async def one(node):
        p = dict(params or {})
        p["hostname"] = (node.get("hostname") or "").strip()
        try:
            res = await agent_exec(app_, node, action, p, timeout=timeout)
            ok = bool(res.get("ok", True))
        except Exception as e:
            # agent_exec raises for status, and httpx's message drops the body —
            # so dig the agent's own error out of the response before reporting it
            msg = str(e)
            resp = getattr(e, "response", None)
            if resp is not None:
                try:
                    msg = ((resp.json() or {}).get("error") or "").strip() or msg
                except Exception:
                    pass
            if "unknown action" in msg:
                msg = ("this node's agent is too old for the landing-page actions — "
                       "push the current agent to it first with Update agent")
            res, ok = {"ok": False, "error": msg}, False
        # tag the shape so the shared result renderer doesn't mistake fields like
        # "verified" for the SSH action's meaning of the same name
        if isinstance(res, dict):
            res.setdefault("kind", "landing")
        store.audit("ui", label, None, node["uid"], json.dumps(res))
        return {"uid": node["uid"], "node_id": node["node_id"], "name": node["name"],
                "ok": ok, "result": res}
    return await asyncio.gather(*[one(n) for n in nodes])


@app.post("/api/landing/nodes")
async def landing_node_status(payload: LandingNodesRequest, request: Request):
    """What each selected node currently serves."""
    store, nodes = _eb_targets(request, payload.node_ids)
    results = await _landing_fanout(request.app, store, nodes, "landing_status", None,
                                    25, "landing_status")
    return {"results": results, "status": _landing_summary()}


@app.post("/api/landing/deploy")
async def landing_deploy(payload: LandingDeployRequest, request: Request):
    """Push the rebuilt page to the selected nodes over the mTLS agent channel.

    Every node gets the identical file; only the target path differs. The agent
    verifies the sha256 before it touches anything, backs up the page it is
    replacing, and swaps atomically.
    """
    store, nodes = _eb_targets(request, payload.node_ids)
    try:
        content, sha, version = local_landing_source()
    except Exception:
        raise HTTPException(400, "no rebuilt page to deploy — run Rebuild first")
    if not version:
        raise HTTPException(400, "the rebuilt page has no version marker — rebuild it")

    params = {"content": content, "sha256": sha,
              "create_missing": payload.create_missing, "force": payload.force}
    job_id = uuid.uuid4().hex
    store.record_job(job_id, "landing_deploy",
                     json.dumps({"nodes": len(nodes), "version": version, "sha256": sha}),
                     len(nodes))
    results = await _landing_fanout(request.app, store, nodes, "landing_deploy", params,
                                    120, "landing_deploy")
    for r in results:
        store.record_target(job_id, r["uid"], "done" if r["ok"] else "failed", None,
                            json.dumps(r["result"]))
    ok_count = sum(1 for r in results if r["ok"])
    status = "done" if ok_count == len(results) else ("failed" if ok_count == 0 else "partial")
    store.finish_job(job_id, status)
    return {"job_id": job_id, "status": status, "version": version, "sha256": sha,
            "results": results}


@app.post("/api/landing/revert")
async def landing_revert(payload: LandingRevertRequest, request: Request):
    """Put the previously served page back on the selected nodes, from the backup
    the agent kept. Per-node, so one bad page doesn't need a fleet-wide rollback."""
    store, nodes = _eb_targets(request, payload.node_ids)
    params = {"version": (payload.version or "").strip().lower() or None}
    job_id = uuid.uuid4().hex
    store.record_job(job_id, "landing_revert",
                     json.dumps({"nodes": len(nodes), "version": params["version"]}),
                     len(nodes))
    results = await _landing_fanout(request.app, store, nodes, "landing_revert", params,
                                    60, "landing_revert")
    for r in results:
        store.record_target(job_id, r["uid"], "done" if r["ok"] else "failed", None,
                            json.dumps(r["result"]))
    ok_count = sum(1 for r in results if r["ok"])
    status = "done" if ok_count == len(results) else ("failed" if ok_count == 0 else "partial")
    store.finish_job(job_id, status)
    return {"job_id": job_id, "status": status, "results": results}


# ===== distro / OS upgrade ==================================================
# The dry run (scan + check) changes nothing on the nodes beyond an optional
# `apt-get update`. The upgrade itself is a rolling background job — default
# one node at a time, because every target is a live exit gateway that goes
# through a reboot on the way.

_DISTRO_CACHE_TTL = 6 * 3600       # release catalog + USN feed
_DISTRO_SCAN_TTL = 15 * 60         # node scans reused by /check inside this window
_DISTRO_NODE_TIMEOUT = 100 * 60    # hard cap per node
_DISTRO_OFFLINE_GRACE = 25 * 60    # max unreachable stretch (reboot + fsck headroom)
_DISTRO_VERIFY_GRACE = 12 * 60     # services must be back this long after boot


def _distro_state(app_):
    if not hasattr(app_.state, "distro_scan"):
        app_.state.distro_scan = {}       # uid -> {"ts", "res"}
        app_.state.distro_catalog = None  # {"ts", "catalog", "source"}
        app_.state.distro_usns = {}       # codename -> {"ts", "top", "source", "error"}
        app_.state.distro_plans = {}      # uid -> plan from the last /check
        app_.state.distro_job = None
    return app_.state


async def _distro_fanout(app_, store, nodes, action, params, timeout, label):
    async def one(node):
        try:
            res = await agent_exec(app_, node, action, params or {}, timeout=timeout)
            ok = bool(res.get("ok", True))
        except Exception as e:
            # httpx's exception message drops the response body — dig the
            # agent's own error out before reporting it (see _landing_fanout)
            msg = str(e)
            resp = getattr(e, "response", None)
            if resp is not None:
                try:
                    msg = ((resp.json() or {}).get("error") or "").strip() or msg
                except Exception:
                    pass
            if "unknown action" in msg:
                msg = ("this node's agent predates the distro actions — "
                       "push agent 0.12.0 to it first with Update agent")
            res, ok = {"ok": False, "error": msg}, False
        if isinstance(res, dict):
            res.setdefault("kind", "distro")
        store.audit("ui", label, None, node["uid"], json.dumps(res))
        return {"uid": node["uid"], "node_id": node["node_id"], "name": node["name"],
                "ok": ok, "result": res}
    return await asyncio.gather(*[one(n) for n in nodes])


async def _distro_catalog(app_):
    """Latest-release catalog, live from endoflife.date with a conservative
    static fallback (which may lag, but never invents a release)."""
    st = _distro_state(app_)
    c = st.distro_catalog
    if c and time.time() - c["ts"] < _DISTRO_CACHE_TTL:
        return c
    try:
        catalog, source = {}, "live (endoflife.date)"
        async with httpx.AsyncClient(timeout=10.0) as client:
            for did, url in distro.ENDOFLIFE_URLS.items():
                r = await client.get(url)
                r.raise_for_status()
                rows = distro.parse_endoflife(did, r.json())
                if not rows:
                    raise ValueError(f"empty catalog for {did}")
                catalog[did] = rows
    except Exception as e:
        catalog = dict(distro.STATIC_CATALOG)
        source = f"static fallback — endoflife.date unreachable ({e.__class__.__name__})"
    st.distro_catalog = {"ts": time.time(), "catalog": catalog, "source": source}
    return st.distro_catalog


_USN_PAGES = 3          # 3 × the API's hard limit of 20 = 60 newest notices
_CVE_FETCH_CAP = 16     # per-CVE severity lookups per release check (2 × 8 picks)


async def _distro_usn_top(app_, codename):
    """Top ops-relevant USNs for one Ubuntu release, cached.

    The list feed carries no severity at all (empty cvss/priority), so this
    runs in two stages: page the newest notices, preselect the ops-relevant
    ones, then fetch per-CVE detail for a bounded number of their CVEs and
    re-rank on real CVSS/priority."""
    st = _distro_state(app_)
    c = st.distro_usns.get(codename)
    if c and time.time() - c["ts"] < _DISTRO_CACHE_TTL:
        return c
    source = distro.USN_URL.format(codename=codename, offset=0)
    entry = {"ts": time.time(), "top": [], "source": source, "error": None}
    try:
        async with httpx.AsyncClient(timeout=15.0,
                                     headers={"Accept": "application/json"}) as client:
            notices = []
            for page in range(_USN_PAGES):
                r = await client.get(distro.USN_URL.format(codename=codename,
                                                           offset=page * 20))
                r.raise_for_status()
                batch = (r.json() or {}).get("notices") or []
                notices.extend(batch)
                if len(batch) < 20:
                    break
            picked = distro.rank_usns(notices, limit=8)
            wanted = []
            for item in picked:
                wanted.extend(item.get("cves", [])[:2])
            wanted = list(dict.fromkeys(wanted))[:_CVE_FETCH_CAP]

            async def one_cve(cid):
                try:
                    rr = await client.get(distro.CVE_URL.format(cve=cid))
                    rr.raise_for_status()
                    d = rr.json() or {}
                    return cid, {"cvss3": d.get("cvss3"), "priority": d.get("priority")}
                except Exception:
                    return cid, None
            pairs = await asyncio.gather(*[one_cve(c_) for c_ in wanted])
            scores = {cid: s for cid, s in pairs if s}
            entry["top"] = distro.rescore_with_cves(picked, scores, limit=5)
    except httpx.HTTPStatusError as e:
        code = e.response.status_code
        entry["error"] = (f"the USN feed has no data for release {codename!r} "
                          f"(HTTP {code}" + (" — EOL release?" if code in (404, 422) else "") + ")")
    except Exception as e:
        entry["error"] = f"USN feed unavailable: {e}"
    st.distro_usns[codename] = entry
    return entry


@app.post("/api/distro/scan")
async def distro_scan(payload: DistroNodesRequest, request: Request):
    """Inventory only: distro, kernel, hardware, pending updates per node."""
    store, nodes = _eb_targets(request, payload.node_ids)
    params = {"check_updates": True, "refresh_lists": payload.refresh_lists}
    results = await _distro_fanout(request.app, store, nodes, "os_info", params,
                                   240, "distro_scan")
    st = _distro_state(request.app)
    for r in results:
        if r["ok"]:
            st.distro_scan[r["uid"]] = {"ts": time.time(), "res": r["result"]}
    return {"results": results}


@app.post("/api/distro/check")
async def distro_check(payload: DistroNodesRequest, request: Request):
    """The dry run: per node the current OS + hardware, the suggested upgrade,
    compatibility checks, and per release the top ops-relevant CVEs. Nothing is
    changed on the nodes (beyond the optional apt list refresh in the scan)."""
    store, nodes = _eb_targets(request, payload.node_ids)
    app_ = request.app
    st = _distro_state(app_)
    now = time.time()
    fresh = {n["uid"] for n in nodes
             if (e := st.distro_scan.get(n["uid"])) and now - e["ts"] < _DISTRO_SCAN_TTL}
    scan_errors = {}
    stale = [n for n in nodes if n["uid"] not in fresh]
    if stale:
        params = {"check_updates": True, "refresh_lists": payload.refresh_lists}
        for r in await _distro_fanout(app_, store, stale, "os_info", params,
                                      240, "distro_scan"):
            if r["ok"]:
                st.distro_scan[r["uid"]] = {"ts": now, "res": r["result"]}
            else:
                scan_errors[r["uid"]] = r["result"].get("error") or "scan failed"
    cat = await _distro_catalog(app_)

    results, cves = [], {}
    for n in nodes:
        uid = n["uid"]
        cached = st.distro_scan.get(uid)
        if not cached:
            results.append({"uid": uid, "node_id": n["node_id"], "name": n["name"],
                            "ok": False, "error": scan_errors.get(uid, "scan failed")})
            continue
        osinfo = cached["res"]
        plan = distro.plan_upgrade(osinfo, cat["catalog"])
        checks = distro.compat_checks(osinfo, plan)
        st.distro_plans[uid] = plan
        os_ = osinfo.get("os") or {}
        cve_key = os_.get("codename") if os_.get("id") == "ubuntu" else os_.get("id")
        results.append({"uid": uid, "node_id": n["node_id"], "name": n["name"],
                        "ok": plan.get("error") is None, "error": plan.get("error"),
                        "scan": osinfo, "plan": plan, "checks": checks,
                        "compat_ok": distro.compat_ok(checks), "cve_key": cve_key})
        if cve_key and cve_key not in cves:
            if os_.get("id") == "ubuntu":
                e = await _distro_usn_top(app_, cve_key)
                cves[cve_key] = {k: e.get(k) for k in ("top", "source", "error")}
            elif os_.get("id") == "debian":
                cves[cve_key] = {"top": [], "source": distro.DEBIAN_SECURITY_URL,
                                 "error": "no compact Debian feed — see the DSA list"}
    return {"results": results, "cves": cves, "catalog_source": cat["source"],
            "recommendations": distro.recommend_actions(results, cves)}


@app.post("/api/distro/upgrade")
async def distro_upgrade(payload: DistroUpgradeRequest, request: Request):
    """Start the rolling headless upgrade job. Requires a prior dry run for
    every target (that is where mode feasibility and compat were established)
    and an explicit confirm — these nodes reboot."""
    store, nodes = _eb_targets(request, payload.node_ids)
    app_ = request.app
    st = _distro_state(app_)
    if payload.mode not in ("packages", "release"):
        raise HTTPException(400, "mode must be packages or release")
    if payload.reboot not in ("auto", "always", "never"):
        raise HTTPException(400, "reboot must be auto, always or never")
    if not payload.confirm:
        raise HTTPException(400, "confirm required — this upgrade reboots exit gateways")
    if st.distro_job and not st.distro_job.get("finished"):
        raise HTTPException(409, "a distro upgrade job is already running")
    conc = max(1, min(int(payload.concurrency or 1), 4))

    missing = [n["name"] or n["node_id"] for n in nodes if n["uid"] not in st.distro_plans]
    if missing:
        raise HTTPException(400, "run the dry run first — no check result for: "
                            + ", ".join(missing[:5]))
    blocked = []
    for n in nodes:
        plan = st.distro_plans[n["uid"]]
        if payload.mode == "release" and not plan.get("release"):
            blocked.append(f'{n["name"] or n["node_id"]} (no release upgrade available)')
        osinfo = (st.distro_scan.get(n["uid"]) or {}).get("res")
        if osinfo and not distro.compat_ok(distro.compat_checks(osinfo, plan)):
            blocked.append(f'{n["name"] or n["node_id"]} (compatibility check failed)')
    if blocked:
        raise HTTPException(400, "not starting: " + "; ".join(blocked[:5]))

    job_id = uuid.uuid4().hex
    job = {"job_id": job_id, "started_at": time.time(), "finished": False,
           "cancelled": False, "mode": payload.mode, "reboot": payload.reboot,
           "concurrency": conc, "backup": payload.backup,
           "nodes": {n["uid"]: {"uid": n["uid"], "name": n["name"] or n["node_id"],
                                "status": "queued", "phase": "queued", "pct": 0,
                                "eta_epoch": None, "error": None, "log_line": None,
                                "pkg_total": None, "pkg_done": None,
                                "started_at": None, "finished_at": None,
                                "os_version": None, "verify": None, "backup": None,
                                "note": None}
                     for n in nodes},
           "order": [n["uid"] for n in nodes]}
    st.distro_job = job
    store.record_job(job_id, "distro_upgrade",
                     json.dumps({"mode": payload.mode, "reboot": payload.reboot,
                                 "concurrency": conc, "backup": payload.backup,
                                 "nodes": len(nodes)}), len(nodes))
    asyncio.create_task(_distro_job_run(app_, nodes, job))
    return {"job_id": job_id, "queued": len(nodes), "concurrency": conc}


async def _distro_job_run(app_, nodes, job):
    store = app_.state.store
    sem = asyncio.Semaphore(job["concurrency"])

    async def one(node):
        ns = job["nodes"][node["uid"]]
        async with sem:
            if job["cancelled"]:
                ns.update(status="cancelled", phase="cancelled")
                store.record_target(job["job_id"], node["uid"], "failed", None,
                                    json.dumps({"ok": False, "error": "cancelled before start"}))
                return
            await _distro_upgrade_one(app_, store, job, node, ns)

    try:
        await asyncio.gather(*[one(n) for n in nodes])
    finally:
        job["finished"] = True
        job["finished_at"] = time.time()
        oks = sum(1 for ns in job["nodes"].values() if ns["status"] == "done")
        status = "done" if oks == len(job["nodes"]) else ("failed" if oks == 0 else "partial")
        store.finish_job(job["job_id"], status)


async def _distro_upgrade_one(app_, store, job, node, ns):
    """Drive one node through start → poll → (reboot gap) → verify → done.
    The node being unreachable is EXPECTED mid-job (reboot, agent restarted by
    apt) — only a long silence fails it."""
    plan = _distro_state(app_).distro_plans.get(node["uid"]) or {}
    params = {"mode": job["mode"], "reboot": job["reboot"]}
    if job["mode"] == "release":
        rel = plan.get("release") or {}
        params["target"] = rel.get("target_cycle")
        params["target_codename"] = rel.get("target_codename")
    ns.update(status="running", phase="starting", started_at=time.time())
    result = {"ok": False}
    try:
        if job.get("backup"):
            # complete backup BEFORE anything is touched: stop-tar-restart on
            # the node, archive pulled and sha256-verified here. If it fails,
            # the node keeps its current OS — no backup, no upgrade.
            ns["phase"] = "backup"
            BACKUPS.mkdir(parents=True, exist_ok=True)
            try:
                bres = await _backup_node(app_, node)
            except Exception as e:
                bres = {"ok": False, "error": str(e)}
            ns["backup"] = {k: bres.get(k) for k in
                            ("ok", "filename", "saved_path", "local_size", "error")}
            store.audit("ui", "distro_backup", job["job_id"], node["uid"], json.dumps(bres))
            if not bres.get("ok"):
                raise RuntimeError("pre-upgrade backup failed — upgrade not started: "
                                   + (bres.get("error") or "unknown error"))
        res = await agent_exec(app_, node, "distro_upgrade", params, timeout=60)
        if not res.get("ok"):
            raise RuntimeError(res.get("error") or "agent refused to start the upgrade")
        deadline = time.time() + _DISTRO_NODE_TIMEOUT
        offline_since = None
        verify_since = None
        while time.time() < deadline:
            await asyncio.sleep(5)
            try:
                st = await agent_exec(app_, node, "distro_upgrade_status", {}, timeout=15)
                offline_since = None
            except Exception:
                if offline_since is None:
                    offline_since = time.time()
                    ns["phase"] = "offline — rebooting or agent restarting"
                elif time.time() - offline_since > _DISTRO_OFFLINE_GRACE:
                    raise RuntimeError(
                        f"node stayed unreachable for {_DISTRO_OFFLINE_GRACE // 60} min "
                        "— check it manually (console/SSH)")
                continue
            phase = st.get("phase")
            tail = [ln for ln in (st.get("log_tail") or "").strip().splitlines() if ln.strip()]
            ns.update(phase=phase, pct=st.get("pct"), eta_epoch=st.get("eta_epoch"),
                      pkg_total=st.get("pkg_total"), pkg_done=st.get("pkg_done"),
                      os_version=st.get("os_version"), verify=st.get("verify"),
                      note=st.get("note"), log_line=tail[-1] if tail else None)
            if phase == "done":
                result = {"ok": True, **{k: st.get(k) for k in
                          ("mode", "os_version", "verify", "needs_reboot", "note")}}
                ns.update(status="done", pct=100, finished_at=time.time())
                break
            if phase == "failed":
                raise RuntimeError(st.get("error") or "upgrade failed — see the node's log")
            if phase == "verifying":
                verify_since = verify_since or time.time()
                if time.time() - verify_since > _DISTRO_VERIFY_GRACE:
                    bad = [c["check"] for c in (st.get("verify") or []) if not c["ok"]]
                    raise RuntimeError("upgrade finished but services did not come back: "
                                       + (", ".join(bad) or "unknown"))
        else:
            raise RuntimeError(f"timed out after {_DISTRO_NODE_TIMEOUT // 60} min")
    except Exception as e:
        result = {"ok": False, "error": str(e)}
        ns.update(status="failed", phase="failed", error=str(e), finished_at=time.time())
    if ns.get("backup") is not None:
        result["backup"] = ns["backup"]
    store.record_target(job["job_id"], node["uid"],
                        "done" if result.get("ok") else "failed", None, json.dumps(result))
    store.audit("ui", "distro_upgrade", job["job_id"], node["uid"], json.dumps(result))
    with contextlib.suppress(Exception):
        await repoll_nodes(app_, [node])


@app.get("/api/distro/progress")
async def distro_progress(request: Request):
    st = _distro_state(request.app)
    job = st.distro_job
    if not job:
        return {"job": None}
    counts = {"done": 0, "failed": 0, "running": 0, "queued": 0, "cancelled": 0}
    for ns in job["nodes"].values():
        counts[ns["status"]] = counts.get(ns["status"], 0) + 1
    # rough overall ETA: the latest in-flight ETA, plus queued nodes at the
    # average duration of the ones already finished (10 min until known)
    overall_eta = None
    if not job["finished"]:
        now = time.time()
        durations = [ns["finished_at"] - ns["started_at"] for ns in job["nodes"].values()
                     if ns["status"] == "done" and ns["started_at"] and ns["finished_at"]]
        avg = (sum(durations) / len(durations)) if durations else 600
        inflight = [ns["eta_epoch"] for ns in job["nodes"].values()
                    if ns["status"] == "running" and ns.get("eta_epoch")]
        # no in-flight ETA and nothing queued -> we know nothing yet (e.g. all
        # runners still in backup/starting); better no ETA than "any moment"
        if inflight or counts["queued"]:
            base = max(inflight) if inflight else now
            overall_eta = base + counts["queued"] * avg / job["concurrency"]
    return {"job": {k: job.get(k) for k in ("job_id", "started_at", "finished",
                                            "finished_at", "cancelled", "mode",
                                            "reboot", "concurrency")},
            "counts": counts, "overall_eta_epoch": overall_eta,
            "nodes": [job["nodes"][u] for u in job["order"]]}


@app.post("/api/distro/cancel")
async def distro_cancel(request: Request):
    _require_pki(request)
    st = _distro_state(request.app)
    job = st.distro_job
    if not job or job.get("finished"):
        raise HTTPException(400, "no distro upgrade job is running")
    job["cancelled"] = True
    return {"ok": True, "note": "queued nodes will be skipped; in-flight upgrades "
                                "run to completion (apt cannot be safely aborted)"}


@app.get("/api/wallet/list")
def wallet_list():
    # names + whether nym-cli is available locally; price is best-effort
    return {
        "wallets": wallet.list_wallets(),
        "nym_cli": wallet.have_nym_cli(),
        "wallet_dir": wallet.display_path(wallet.WALLET_DIR),
    }


@app.post("/api/wallet/query")
def wallet_query(payload: WalletQueryRequest):
    if not payload.wallets:
        raise HTTPException(400, "no wallets selected")
    if not wallet.have_nym_cli():
        raise HTTPException(400, "nym-cli not found on the orchestrator host")
    rows = wallet.query_wallets(payload.wallets, payload.password, with_usd=payload.with_usd)
    return {"results": rows}


@app.post("/api/wallet/redeem")
def wallet_redeem(payload: WalletRedeemRequest):
    # IRREVERSIBLE: require explicit confirmation from the operator
    if not payload.confirm:
        raise HTTPException(400, "redeem requires confirm=true")
    if not payload.wallets:
        raise HTTPException(400, "no wallets selected")
    if not wallet.have_nym_cli():
        raise HTTPException(400, "nym-cli not found on the orchestrator host")
    results = wallet.redeem_rewards(payload.wallets, payload.password)
    csv_info = wallet.write_withdrawal_csv(results)   # one dated file for this run
    return {"results": results, "csv": csv_info}


@app.post("/api/wallet/send")
def wallet_send(payload: WalletSendRequest):
    # IRREVERSIBLE: require explicit confirmation and a valid receiver
    if not payload.confirm:
        raise HTTPException(400, "send requires confirm=true")
    if not payload.wallets:
        raise HTTPException(400, "no wallets selected")
    if not wallet.validate_address(payload.receiver):
        raise HTTPException(400, "invalid receiver address")
    if not payload.send_max and (payload.amount_nym is None or payload.amount_nym <= 0):
        raise HTTPException(400, "provide amount_nym > 0 or send_max=true")
    if not wallet.have_nym_cli():
        raise HTTPException(400, "nym-cli not found on the orchestrator host")
    results = [wallet.send_from(name, payload.password, payload.receiver,
                                amount_nym=payload.amount_nym, send_max=payload.send_max)
               for name in payload.wallets]
    return {"results": results}


@app.post("/api/wallet/add")
def wallet_add(payload: WalletAddRequest):
    try:
        wallet.add_wallet(payload.name, payload.mnemonic, payload.password,
                          overwrite=payload.overwrite)
    except wallet.WalletError as e:
        raise HTTPException(400, str(e))
    return {"ok": True, "name": payload.name.strip()}


@app.post("/api/wallet/export")
def wallet_export(payload: WalletExportRequest):
    # reveals a mnemonic to the local operator UI only (localhost-bound app)
    try:
        mnemonic = wallet.decrypt_mnemonic(payload.name, payload.password)
    except wallet.WalletError as e:
        raise HTTPException(400, str(e))
    return {"ok": True, "name": payload.name, "mnemonic": mnemonic}


@app.post("/api/wallet/delete")
def wallet_delete(payload: WalletDeleteRequest):
    if not payload.confirm:
        raise HTTPException(400, "delete requires confirm=true")
    wallet.delete_wallet(payload.name)
    return {"ok": True, "name": payload.name}


@app.get("/api/wallet/rewards-files")
def wallet_rewards_files():
    # list of per-withdrawal CSVs (newest first) + overall totals
    return {"files": wallet.list_rewards_files(), **wallet.rewards_summary()}


@app.get("/api/wallet/rewards-file/{filename}")
def wallet_rewards_file(filename: str):
    # download one session CSV; filename is validated in the wallet module
    try:
        text = wallet.read_rewards_file(filename)
    except wallet.WalletError as e:
        raise HTTPException(404, str(e))
    return Response(content=text, media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@app.post("/api/peers")
async def api_peers(payload: PeersRequest, request: Request):
    app_ = request.app
    _require_pki(request)
    store = app_.state.store
    node = store.get_node(payload.node_id)
    if not node:
        raise HTTPException(404, "node not found")
    try:
        res = await agent_exec(app_, node, "peers", {}, timeout=15)
    except Exception as e:
        return {"ok": False, "error": str(e), "node": {"uid": node["uid"], "name": node["name"]}}

    fleet_by_ip = {}
    for n in store.list_nodes():
        fleet_by_ip[n["ip"]] = {"uid": n["uid"], "name": n["name"]}

    topo = await fetch_nym_topology()
    peers = res.get("peers", []) or []
    clients = res.get("clients", []) or []
    wg_clients = res.get("wg_clients", []) or []

    # normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) so every IP is clean
    for p in peers:
        p["ip"] = _unmap(p.get("ip"))
    for c in clients:
        c["ip"] = _unmap(c.get("ip"))
    for w in wg_clients:
        w["ip"] = _unmap(w.get("ip"))

    # fleet membership + advertised node hostname from topology (still useful)
    fleet_count = 0
    for p in peers:
        ip = p["ip"]
        nip = _norm_ip(ip) or ip
        rec = topo.get(nip) or {}
        m = fleet_by_ip.get(ip) or fleet_by_ip.get(nip)
        if m and m["uid"] != node["uid"]:
            p["fleet"] = m
            fleet_count += 1
        host = rec.get("host") or (m["name"] if m else None)
        if host:
            p["host"] = host            # advertised node hostname, or our fleet name

    # LOCATION comes from GeoIP on the raw IP — uniform for every endpoint, and
    # the only thing that works for inbound peers (source IP) and clients. The
    # topology country is only a fallback when GeoIP is off.
    all_ips = [p["ip"] for p in peers] + [c["ip"] for c in clients] + [w["ip"] for w in wg_clients]
    geo, ptr = await asyncio.gather(geolocate_ips(all_ips), resolve_ptr(all_ips))

    for p in peers:
        g = geo.get(p["ip"])
        if g:
            if g.get("cc"):
                p["cc"] = g["cc"]
            if g.get("city"):
                p["city"] = g["city"]
            if g.get("lat") is not None:
                p["lat"] = g["lat"]
                p["lon"] = g["lon"]
            p["geo"] = True
        if not p.get("cc"):                    # GeoIP off / miss -> topology country
            nip = _norm_ip(p["ip"]) or p["ip"]
            tcc = _iso2((topo.get(nip) or {}).get("cc"))
            m = p.get("fleet")
            if not tcc and m:
                tcc = (m["name"][:2].upper() if len(m["name"]) >= 2 else None)
            if tcc:
                p["cc"] = tcc
        if not p.get("host") and ptr.get(p["ip"]):
            p["host"] = ptr[p["ip"]]           # reverse-DNS hostname

    located = sum(1 for p in peers if p.get("cc") or p.get("lat") is not None)
    located_up = sum(1 for p in peers if (p.get("cc") or p.get("lat") is not None) and (p.get("dir") in ("up", "both")))
    located_down = sum(1 for p in peers if (p.get("cc") or p.get("lat") is not None) and (p.get("dir") in ("down", "both")))

    client_located = 0
    for c in clients:
        g = geo.get(c["ip"])
        if g:
            for k in ("cc", "country", "city", "lat", "lon"):
                if g.get(k) is not None:
                    c[k] = g[k]
            if g.get("cc") or g.get("lat") is not None:
                client_located += 1
        if ptr.get(c["ip"]):
            c["host"] = ptr[c["ip"]]

    wg_located = 0
    for w in wg_clients:
        g = geo.get(w["ip"])
        if g:
            for k in ("cc", "country", "city", "lat", "lon"):
                if g.get(k) is not None:
                    w[k] = g[k]
            if g.get("cc") or g.get("lat") is not None:
                wg_located += 1
        if ptr.get(w["ip"]):
            w["host"] = ptr[w["ip"]]

    store.audit("ui", "peers", None, node["uid"],
                json.dumps({"total": res.get("total_peers"), "located": located, "fleet": fleet_count}))

    return {
        "ok": bool(res.get("ok")),
        "node": {"uid": node["uid"], "name": node["name"]},
        "ports": res.get("ports"),
        "total_peers": res.get("total_peers", 0),
        "total_conns": res.get("total_conns", 0),
        "upstream": res.get("upstream", 0),
        "downstream": res.get("downstream", 0),
        "located": located,
        "located_up": located_up,
        "located_down": located_down,
        "fleet_peers": fleet_count,
        "topology_known": bool(topo),
        "geoip": _geoip_mode(),
        "clients": clients,
        "client_count": res.get("client_count", 0),
        "client_conns": res.get("client_conns", 0),
        "client_located": client_located,
        "client_geo": _geoip_mode(),
        "client_ports": res.get("client_ports"),
        "wg_clients": wg_clients,
        "wg_count": res.get("wg_count", 0),
        "wg_located": wg_located,
        "wg_available": res.get("wg_available", False),
        "onwire_mix": res.get("onwire_mix"),
        "onwire_clients": res.get("onwire_clients"),
        "onwire_peers": res.get("onwire_peers"),
        "peers": peers,
    }


@app.get("/api/settings")
def get_settings(request: Request):
    return {"geoip": _geoip_mode(), "geoip_db_available": bool(MAESTRO_GEOIP_DB)}


class GeoipSetting(BaseModel):
    mode: str


@app.post("/api/settings/geoip")
def set_geoip(payload: GeoipSetting, request: Request):
    try:
        set_geoip_mode(payload.mode.strip().lower())
    except ValueError:
        raise HTTPException(400, "mode must be off, ipapi, or mmdb")
    return {"geoip": _geoip_mode(), "geoip_db_available": bool(MAESTRO_GEOIP_DB)}


@app.get("/api/agent/local")
def agent_local():
    _, version, sha = local_agent_source()
    return {"version": version, "sha256": sha}


@app.get("/api/ssh/key")
def ssh_key(request: Request):
    _require_pki(request)
    key_path, pub = ensure_ssh_key()
    return {"private_key_path": wallet.display_path(key_path), "public_key": pub,
            "ssh_user": SSH_USER,
            "known_hosts": wallet.display_path(SSH_DIR / "known_hosts")}


@app.post("/api/ssh/install")
async def ssh_install(payload: SshInstallRequest, request: Request):
    app_ = request.app
    _require_pki(request)
    store = app_.state.store
    nodes = [n for n in (store.get_node(i) for i in payload.node_ids) if n]
    if not nodes:
        raise HTTPException(400, "no valid target nodes")
    _, pub = ensure_ssh_key()
    pubkeys = [pub] + [k.strip() for k in payload.extra_pubkeys if k.strip()]
    results = await _f2b_fanout(app_, store, nodes, "ssh_add_key",
                                {"public_keys": pubkeys, "user": SSH_USER}, 20, "ssh_add_key")
    return {"results": results}


@app.post("/api/ssh/verify")
async def ssh_verify(payload: SshNodesRequest, request: Request):
    app_ = request.app
    _require_pki(request)
    store = app_.state.store
    nodes = [n for n in (store.get_node(i) for i in payload.node_ids) if n]
    if not nodes:
        raise HTTPException(400, "no valid target nodes")

    async def one(node):
        ok, detail = await ssh_verify_login(node)
        store.audit("ui", "ssh_verify", None, node["uid"], json.dumps({"ok": ok, "detail": detail}))
        return {"uid": node["uid"], "name": node["name"], "ok": ok,
                "result": {"ok": ok, "verified": ok, "detail": detail}}
    results = await asyncio.gather(*[one(n) for n in nodes])
    return {"results": results}


@app.post("/api/ssh/status")
async def ssh_status(payload: SshNodesRequest, request: Request):
    app_ = request.app
    _require_pki(request)
    store = app_.state.store
    nodes = [n for n in (store.get_node(i) for i in payload.node_ids) if n]
    if not nodes:
        raise HTTPException(400, "no valid target nodes")
    results = await _f2b_fanout(app_, store, nodes, "ssh_status", {"user": SSH_USER}, 15, "ssh_status")
    return {"results": results}


@app.post("/api/ssh/harden")
async def ssh_harden(payload: SshHardenRequest, request: Request):
    app_ = request.app
    _require_pki(request)
    store = app_.state.store
    nodes = [n for n in (store.get_node(i) for i in payload.node_ids) if n]
    if not nodes:
        raise HTTPException(400, "no valid target nodes")
    mode = "on" if payload.password == "on" else "off"
    job_id = uuid.uuid4().hex
    store.record_job(job_id, "ssh_harden", json.dumps({"mode": mode, "nodes": len(nodes)}), len(nodes))

    async def one(node):
        # SAFETY GATE: never disable password auth unless a real key login is confirmed first
        if mode == "off":
            vok, detail = await ssh_verify_login(node)
            if not vok:
                res = {"ok": False, "verified": False,
                       "error": "key login not verified — skipped to avoid lockout (" + detail + ")"}
                return {"uid": node["uid"], "name": node["name"], "ok": False, "result": res}
        try:
            res = await agent_exec(app_, node, "ssh_harden", {"password": mode, "user": SSH_USER}, timeout=30)
            res["verified"] = True
            ok = bool(res.get("ok"))
        except Exception as e:
            res, ok = {"ok": False, "error": str(e)}, False
        return {"uid": node["uid"], "name": node["name"], "ok": ok, "result": res}

    results = await asyncio.gather(*[one(n) for n in nodes])
    for r in results:
        store.record_target(job_id, r["uid"], "done" if r["ok"] else "failed", None, json.dumps(r["result"]))
        store.audit("ui", "ssh_harden", job_id, r["uid"], json.dumps(r["result"]))
    ok_count = sum(1 for r in results if r["ok"])
    status = "done" if ok_count == len(results) else ("failed" if ok_count == 0 else "partial")
    store.finish_job(job_id, status)
    return {"job_id": job_id, "status": status, "results": results}


@app.post("/api/agent/update")
async def agent_update(payload: AgentUpdateRequest, request: Request):
    app_ = request.app
    _require_pki(request)
    store = app_.state.store
    nodes = [n for n in (store.get_node(i) for i in payload.node_ids) if n]
    if not nodes:
        raise HTTPException(400, "no valid target nodes")

    content, version, sha = local_agent_source()
    params = {"content": content, "sha256": sha, "restart": payload.restart}

    job_id = uuid.uuid4().hex
    store.record_job(job_id, "update_agent",
                     json.dumps({"version": version, "sha256": sha, "restart": payload.restart}),
                     len(nodes))

    async def run_one(node):
        try:
            res = await agent_exec(app_, node, "update_agent", params, timeout=30)
            ok = bool(res.get("ok", False))
        except Exception as e:
            res, ok = {"ok": False, "error": str(e)}, False
        store.record_target(job_id, node["uid"],
                            "done" if ok else "failed", None, json.dumps(res))
        store.audit("ui", "update_agent", job_id, node["uid"], json.dumps(res))
        return {"uid": node["uid"], "node_id": node["node_id"], "name": node["name"], "ok": ok, "result": res}

    results = await asyncio.gather(*[run_one(n) for n in nodes])
    ok_count = sum(1 for r in results if r["ok"])
    status = "done" if ok_count == len(results) else ("failed" if ok_count == 0 else "partial")
    store.finish_job(job_id, status)
    return {"job_id": job_id, "status": status, "version": version, "sha256": sha, "results": results}


def _agent_exc_msg(e) -> str:
    """agent_exec raises for status and httpx's message drops the body — dig the
    agent's own error out of the response."""
    msg = str(e) or type(e).__name__
    resp = getattr(e, "response", None)
    if resp is not None:
        try:
            msg = ((resp.json() or {}).get("error") or "").strip() or msg
        except Exception:
            pass
    return msg


async def _agent_status_at(app_, node: dict, port: int, timeout: float = 8.0):
    """The node's /v1/status on an explicit port (full mTLS verification), or None."""
    url = f"https://{node['ip']}:{port}/v1/status"
    try:
        async with httpx.AsyncClient(verify=app_.state.pki.mtls_context(), timeout=timeout) as c:
            r = await c.get(url)
            r.raise_for_status()
            return r.json()
    except Exception:
        return None


AGENT_PORT_SETTLE_S = 75    # how long a committed agent may take to come back


async def _migrate_agent_port(app_, store, node: dict, new: int) -> dict:
    """Move one agent to a new listen port without ever losing the node.

    prepare (agent opens the firewall + a second listener on `new`) -> probe `new`
    from here -> commit THROUGH `new` -> wait for the restarted agent on `new` ->
    only then point the registry at it. Any failure before commit leaves the agent
    and the registry exactly where they were.
    """
    old = node["agent_port"]
    res = {"kind": "agent_port", "old_port": old, "port": new, "steps": []}
    step = res["steps"].append

    def adopt(note):
        try:
            store.update_node(node["uid"], {"agent_port": new})
        except Conflict as e:
            res.update(ok=False, error=f"agent is on {new} but the registry refused it: {e}")
            return res
        step(note)
        res["ok"] = True
        return res

    if old == new:
        st = await _agent_status_at(app_, node, new)
        res.update(ok=bool(st), already=True)
        if not st:
            res["error"] = f"registry already says {new}, but the agent does not answer there"
            return res
        # re-running on a migrated node (re)checks that the firewall opening is in
        # the boot rules too — heals nodes whose old rule was never saved
        try:
            per = await agent_exec(app_, node, "agent_port_persist", {}, timeout=60)
            res["firewall"] = per.get("firewall")
        except Exception as e:
            msg = _agent_exc_msg(e)
            res["note"] = ("update the agent to 0.12.11 to check reboot persistence"
                           if "unknown action" in msg else f"persistence check failed: {msg}")
        return res

    # 1. prepare — over the old port
    try:
        prep = await agent_exec(app_, node, "agent_port_prepare", {"port": new}, timeout=120)
    except Exception as e:
        msg = _agent_exc_msg(e)
        if "unknown action" in msg:
            res.update(ok=False, error="this node's agent is too old to move its port (needs "
                                       "0.12.10) — push the current agent first with Update agent")
            return res
        # an earlier run may have committed and died before updating the registry
        st = await _agent_status_at(app_, node, new)
        if st and st.get("listen_port") == new:
            return adopt(f"agent was already listening on {new}; registry updated")
        res.update(ok=False, error=f"prepare failed on port {old}: {msg}")
        return res
    res["firewall"] = prep.get("firewall")
    if not prep.get("ok"):
        res.update(ok=False, error=prep.get("error") or "prepare failed")
        return res
    if prep.get("already"):
        return adopt(f"agent already listens on {new}; registry updated")
    step(f"agent opened a trial listener on {new}")

    async def abort():
        try:
            await agent_exec(app_, node, "agent_port_abort", {}, timeout=20)
            step("trial listener stopped")
        except Exception:
            step("could not stop the trial listener (it expires on its own)")

    # 2. probe the new port from here — the only test that covers provider firewalls
    st = None
    for _ in range(3):
        st = await _agent_status_at(app_, node, new)
        if st:
            break
        await asyncio.sleep(2)
    if not st:
        await abort()
        res.update(ok=False, error=(
            f"port {new} is not reachable from the orchestrator although the agent listens "
            f"on it — most likely a provider/cloud firewall in front of the node. Nothing "
            f"was changed: the agent is still on {old}."))
        return res
    step(f"port {new} reachable over mTLS")

    # 3. commit — through the new port
    try:
        com = await agent_exec(app_, dict(node, agent_port=new), "agent_port_commit",
                               {"port": new}, timeout=30)
    except Exception as e:
        com = {"ok": False, "error": _agent_exc_msg(e)}
    if not com.get("ok"):
        await abort()
        res.update(ok=False, error=f"commit failed, agent still on {old}: {com.get('error')}")
        return res
    step("agent.env updated, agent restarting")

    # 4. the restarted agent must report the new port as its real listen port
    deadline = time.monotonic() + AGENT_PORT_SETTLE_S
    while time.monotonic() < deadline:
        await asyncio.sleep(2)
        st = await _agent_status_at(app_, node, new, timeout=5.0)
        if st and st.get("listen_port") == new:
            return adopt(f"agent restarted on {new}; registry updated")
    if await _agent_status_at(app_, node, old):
        res.update(ok=False, error=(
            f"the agent did not switch: it still answers on {old} (the unit seems to take "
            f"its port from somewhere other than agent.env). Registry unchanged."))
    else:
        res.update(ok=False, error=(
            f"the agent answers on neither {old} nor {new} after the restart — check "
            f"`journalctl -u nym-maestro-agent` on the node. Registry unchanged."))
    return res


@app.post("/api/agent/port")
async def agent_port(payload: AgentPortRequest, request: Request):
    """Move the selected agents to another listen port (default 8484)."""
    app_ = request.app
    _require_pki(request)
    store = app_.state.store
    new = payload.port
    if not 1024 <= new <= 65535:
        raise HTTPException(400, "port must be 1024..65535")
    nodes = [n for n in (store.get_node(i) for i in payload.node_ids) if n]
    if not nodes:
        raise HTTPException(400, "no valid target nodes")

    job_id = uuid.uuid4().hex
    store.record_job(job_id, "agent_port", json.dumps({"port": new, "nodes": len(nodes)}),
                     len(nodes))
    sem = asyncio.Semaphore(4)

    async def run_one(node):
        async with sem:
            try:
                res = await _migrate_agent_port(app_, store, node, new)
            except Exception as e:
                res = {"kind": "agent_port", "ok": False, "old_port": node["agent_port"],
                       "port": new, "error": f"unexpected: {e}"}
        ok = bool(res.get("ok"))
        store.record_target(job_id, node["uid"], "done" if ok else "failed", None, json.dumps(res))
        store.audit("ui", "agent_port", job_id, node["uid"], json.dumps(res))
        return {"uid": node["uid"], "node_id": node["node_id"], "name": node["name"],
                "ok": ok, "result": res}

    results = list(await asyncio.gather(*[run_one(n) for n in nodes]))
    ok_count = sum(1 for r in results if r["ok"])
    status = "done" if ok_count == len(results) else ("failed" if ok_count == 0 else "partial")
    store.finish_job(job_id, status)
    fresh = [n for n in (store.get_node(r["uid"]) for r in results) if n]
    await repoll_nodes(app_, fresh)
    return {"job_id": job_id, "status": status, "port": new, "results": results}


def main():
    ap = argparse.ArgumentParser(prog="nym-maestro")
    ap.add_argument("--addr", default="127.0.0.1:7766", help="listen address (keep on localhost)")
    ap.add_argument("--db", default=default_db(), help="path to the SQLite database")
    args = ap.parse_args()
    os.environ["MAESTRO_DB"] = args.db
    host, _, port = args.addr.rpartition(":")
    host = host or "127.0.0.1"

    # The API is unauthenticated and controls the whole fleet + wallet, so refuse
    # to bind anywhere but loopback unless the operator has explicitly set an
    # access token (defence against an accidental `--addr 0.0.0.0` exposure).
    if host not in ("127.0.0.1", "::1", "localhost") and not os.environ.get("MAESTRO_API_TOKEN"):
        ap.error("refusing to bind to a non-loopback address without MAESTRO_API_TOKEN set")

    import uvicorn
    uvicorn.run(app, host=host, port=int(port))


if __name__ == "__main__":
    main()

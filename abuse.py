"""Abuse-reply drafting for nym maestro (orchestrator-side, stdlib-only).

Pure functions, no I/O — testable without the app. The point of the feature is
CONSISTENCY: the same complainant (e.g. Paramount) gets the same reasoning every
time, only the case id changes. So drafting prefers reusing the stored reply of
the most recent case from that complainant (with the case id swapped) over
rendering the template fresh.

Reply canon (all present in DEFAULT_TEMPLATE, keep them when editing):
  mere conduit · content never selected or modified (deliberate part of the
  legal strategy — the mere-conduit safe harbour requires it) · operated by
  Hermes Blockchain Ventures, fully compliant with German and EU law ·
  no client data · no logs · tight exit policy (link) · per-client controls
  (single source: MEASURES — refresh_measures() puts them into EVERY draft,
  reused replies included; a stored reply without control bullets is not reused),
  each matching what the nodes actually enforce (agent EB_SCRIPT / NC_SCRIPT):
  rate limiting (new TCP conns/s, DROP) · concurrency limit (simultaneous
  high-port conns, TCP+UDP, DROP — the anti-BitTorrent measure) · destination
  fan-out limit (TCP only, RST) · destination blocklist · we take this
  seriously. Say "per-client", not "per-user": the rules key on the tunnel
  address, nobody is identified. Re-check these claims when the rules change.

The public notice page of the reported node is linked as {node_url}. It is
always the plain http:// address: since the nym-bridge upgrade (Dec 2026) port
443 on the gateways belongs to the bridge, so https://<hostname>/ no longer
reaches the page (https only on :8443).
"""
import ipaddress
import re

EXIT_POLICY_URL = "https://nymtech.net/.wellknown/network-requester/exit-policy.txt"

# The technical controls a reply claims — ONE source for every draft. Each bullet
# must match what the nodes actually enforce (agent EB_SCRIPT / NC_SCRIPT, check
# fleet state before changing wording). refresh_measures() puts exactly this list
# into every draft, reused replies included, so a change here reaches all future
# replies without re-saving cases.
MEASURES = [
    "- Restrictive exit policy: outbound traffic is limited by the NymVPN exit "
    f"policy ({EXIT_POLICY_URL}), which blocks a large set of ports and "
    "destinations commonly associated with abuse.",
    "- Per-client connection rate limiting: the number of new TCP connections any "
    "single client can open per second is capped; connections above that limit "
    "are dropped.",
    "- Per-client concurrency limit: deployed across all of our exit nodes, this "
    "caps the number of simultaneous connections a single client can hold to high "
    "ports, for both TCP and UDP; new connections beyond that limit are dropped. "
    "Ordinary use stays well below the limit, whereas BitTorrent clients typically "
    "hold hundreds of parallel peer connections — this measure specifically "
    "targets peer-to-peer file sharing.",
    "- Per-client destination limit: this caps how many new distinct TCP "
    "destinations a single client can contact within a given time window; "
    "connections beyond that limit are actively rejected. It targets high-fan-out "
    "patterns such as network scanning.",
    "- Destination blocking: we maintain a fleet-wide blocklist of destination "
    "addresses that have been involved in abuse, which is applied to all exit nodes.",
]

# Placeholders are literal {case_id} / {ip} tokens replaced by render_reply()
# (plain str.replace, NOT str.format — the template may contain braces).
# {node_url} is optional data: a line containing it is dropped entirely when the
# reported IP could not be matched to one of our nodes.
DEFAULT_TEMPLATE = """\
Dear {addressee},

thank you for your notice regarding Case ID {case_id}.

The IP address {ip} is the exit address of a Nym exit gateway operated by us. \
It is part of the Nym mixnet (https://nym.com), a decentralised privacy network \
comparable to Tor. The traffic in question did not originate from us or from any \
customer of ours: as the operator of an exit gateway we act as a mere conduit \
and only relay traffic on behalf of anonymous users of the network. This node \
is operated by Hermes Blockchain Ventures and fully complies with German and \
EU law.

A public notice identifying this server as a Nym exit gateway, together with \
the complete list of our gateway IP addresses, is available at {node_url}

Regarding your report:

- We are a mere conduit. We do not host, store or control any of the content in
  question, and we do not select or modify the transmitted content in any way;
  the connection was routed through our system automatically.
- We hold no client data relating to this traffic. Depending on the client's
  mode, traffic reaches the exit through the Nym mixnet (five layered-encrypted
  hops) or through the two-hop dVPN tunnel. In either case at least two
  separate hops are involved, and the route is selected by the client — not by
  us — from a network of independent operators, so the hops are typically run
  by different, unrelated parties. Our gateway only ever sees the immediately
  preceding hop, never the originating user; it is therefore technically
  impossible for us to identify the source of a connection.
- We keep no logs that would allow attribution of past connections.
{measures}

These controls are centrally managed and rolled out to all of our gateways,
and we continue to review and tighten them as new patterns emerge.

We take abuse reports seriously — the measures above exist precisely to keep
abuse through this exit as low as technically possible, and we review every
report we receive.

Please keep Case ID {case_id} in the subject line of any further correspondence.

Kind regards,
""".replace("{measures}", "\n".join(MEASURES))

CASE_ID_PLACEHOLDER = "[CASE-ID]"

# Ordered by confidence: an explicitly labelled id beats a bare hex token.
_CASE_PATTERNS = [
    re.compile(r"\bcase\s*(?:id|number|no\.?|#)?\s*[:#]?\s*([A-Za-z0-9][A-Za-z0-9._/-]{3,63})", re.I),
    re.compile(r"\b(?:ticket|incident|report|complaint|reference|abuse)"
               r"\s*(?:id|number|no\.?|#)?\s*[:#]?\s*([A-Za-z0-9][A-Za-z0-9._/-]{3,63})", re.I),
    re.compile(r"\bref\.?\s*[:#]\s*([A-Za-z0-9][A-Za-z0-9._/-]{3,63})", re.I),
    re.compile(r"\[([A-Za-z0-9][A-Za-z0-9._/-]{5,63})\]"),   # bracketed subject ref
    re.compile(r"\b([0-9a-f]{12,64})\b", re.I),              # bare long hex token
]

# Words a labelled pattern may capture by accident ("in case you need ...").
_STOPWORDS = {"id", "number", "the", "that", "this", "your", "you"}


def _plausible_id(tok: str) -> bool:
    tok = tok.strip(".,;:")
    if len(tok) < 4 or tok.lower() in _STOPWORDS:
        return False
    return any(c.isdigit() for c in tok)


def extract_case_id(text: str) -> str:
    """Best-effort case/ticket id from a pasted abuse report ('' if none)."""
    for pat in _CASE_PATTERNS:
        for m in pat.finditer(text or ""):
            tok = m.group(1).strip(".,;:")
            if _plausible_id(tok):
                return tok
    return ""


_IP4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IP6_RE = re.compile(r"\b[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){2,7}\b")


def extract_ips(text: str) -> list:
    """Valid, deduped IPs found in the report, public before private."""
    seen, pub, priv = set(), [], []
    for m in list(_IP4_RE.finditer(text or "")) + list(_IP6_RE.finditer(text or "")):
        raw = m.group(0)
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            continue
        s = str(ip)
        if s in seen:
            continue
        seen.add(s)
        (pub if ip.is_global else priv).append(s)
    return pub + priv


def _match_known(text: str, known: list) -> str:
    """Match a previously-seen name in the report (longest first, case-
    insensitive). Only ever suggests names already in the DB — no NER."""
    low = (text or "").lower()
    for name in sorted((n for n in known if n), key=len, reverse=True):
        if name.lower() in low:
            return name
    return ""


def guess_complainant(text: str, known: list) -> str:
    return _match_known(text, known)


def guess_provider(text: str, known: list) -> str:
    """Abuse mails usually arrive via the hoster and often open with its name
    ('ATW Internet Kft.' ...). Match known providers so the reply can be
    addressed 'Dear ATW,'."""
    return _match_known(text, known)


DEFAULT_ADDRESSEE = "Sir or Madam"


def node_notice_url(hostname: str) -> str:
    """Public notice page of a node. Deliberately http:// — on the gateways
    port 443 is the nym-bridge, not the web server."""
    hostname = (hostname or "").strip()
    return f"http://{hostname}" if hostname else ""


_NODE_URL_LINE_RE = re.compile(r"^[^\n]*\{node_url\}[^\n]*\n?(?:[ \t]*\n)?", re.M)


def render_reply(template: str, case_id: str = "", ip: str = "",
                 addressee: str = "", node_url: str = "") -> str:
    """Fill the template. Missing values degrade to readable text, never to an
    empty hole: the operator sees [CASE-ID] and fixes it before sending. The
    node-url line is the exception — without a matched node it is removed
    (with its blank line), because a sentence pointing nowhere is worse than none."""
    template = template or DEFAULT_TEMPLATE
    if node_url:
        template = template.replace("{node_url}", node_url)
    else:
        template = _NODE_URL_LINE_RE.sub("", template)
    return (template
            .replace("{addressee}", addressee or DEFAULT_ADDRESSEE)
            .replace("{case_id}", case_id or CASE_ID_PLACEHOLDER)
            .replace("{ip}", ip or "listed in your report"))


# First line that looks like a salutation — replaced on reuse so a reply that
# went to OVH last time greets ATW this time (body stays verbatim).
_SALUTATION_RE = re.compile(
    r"^(?:dear\b[^\n]{0,80}|hello[^\n]{0,40}|hi[^\n]{0,40}|to whom it may concern[^\n]{0,10})$",
    re.I | re.M)


def swap_salutation(reply: str, addressee: str) -> str:
    """Point the greeting of a reused reply at the new addressee. Only the
    first salutation-looking line is touched; a reply without one is returned
    unchanged rather than guessing where to inject a greeting."""
    if not addressee:
        return reply
    return _SALUTATION_RE.sub(f"Dear {addressee},", reply or "", count=1)


def swap_case_id(reply: str, old_id: str, new_id: str) -> str:
    """Reuse a stored reply verbatim, only the case id changes. If the old reply
    carries no recognisable id to swap, prefix one so the new id is guaranteed
    to appear (identical body, traceable case)."""
    new_id = new_id or CASE_ID_PLACEHOLDER
    if old_id and old_id in (reply or ""):
        return reply.replace(old_id, new_id)
    if CASE_ID_PLACEHOLDER in (reply or ""):
        return reply.replace(CASE_ID_PLACEHOLDER, new_id)
    return f"Case ID: {new_id}\n\n{reply or ''}"


IP_PLACEHOLDER = "[IP]"


def swap_ip(reply: str, old_ip: str, new_ip: str) -> str:
    """Reuse path: the stored reply names the IP of ITS case — swap it for the
    IP of the current report. Whole-token only (1.2.3.4 must not hit inside
    11.2.3.45; a sentence-ending '.' still counts as a boundary). Without a new
    IP the old one becomes a visible [IP] placeholder: a reply naming the wrong
    server is worse than one that obviously needs filling in."""
    reply = reply or ""
    old_ip, new_ip = (old_ip or "").strip(), (new_ip or "").strip()
    if not old_ip or old_ip == new_ip:
        return reply
    pat = re.compile(r"(?<![0-9A-Za-z.:])" + re.escape(old_ip)
                     + r"(?![0-9A-Za-z:]|\.[0-9A-Za-z])")
    return pat.sub(lambda _m: new_ip or IP_PLACEHOLDER, reply)


def prior_ips(prior: dict) -> list:
    """IPs that a stored case's reply may name: its `ip` column, an IP typed
    into `node_name` (older saves stored the bare IP there and left `ip` empty)
    and the IPs of its report. Defanged forms (1[.]2[.]3[.]4) count too."""
    prior = prior or {}
    found = []
    for src in (prior.get("ip"), prior.get("node_name"), prior.get("report_text")):
        for ip in extract_ips((src or "").replace("[.]", ".").replace("[:]", ":")):
            if ip not in found:
                found.append(ip)
    return found


# A bullet is a technical-control claim if it names one of these. Other bullets
# (mere conduit, no client data, no logs) are never touched.
_MEASURE_KEYS = ("exit policy", "rate limit", "rate-limit", "concurrency",
                 "destination limit", "destination blocking", "blocklist",
                 "fan-out limit", "connection limit")
_BULLET_RE = re.compile(r"^[ \t]*[-*•][ \t]+")


def _split_bullets(lines: list) -> list:
    """Group lines into ('bullet', [lines]) / ('text', [line]) runs; indented
    non-empty lines right after a bullet continue it (template wrapping)."""
    out = []
    for ln in lines:
        if _BULLET_RE.match(ln):
            out.append(["bullet", [ln]])
        elif (out and out[-1][0] == "bullet" and ln.strip()
              and ln[:1] in (" ", "\t")):
            out[-1][1].append(ln)
        else:
            out.append(["text", [ln]])
    return out


def refresh_measures(reply: str) -> tuple:
    """Replace every technical-control bullet in a reply with the current
    MEASURES, at the position of the first one; everything else stays word for
    word. Returns (reply, found) — found=False means the reply has no control
    bullets at all and the caller must not send it as is."""
    parts = _split_bullets((reply or "").split("\n"))
    out, inserted = [], False
    for kind, lines in parts:
        flat = " ".join(" ".join(lines).lower().split())   # wrapped bullets too
        is_measure = kind == "bullet" and any(k in flat for k in _MEASURE_KEYS)
        if not is_measure:
            out.extend(lines)
        elif not inserted:
            out.extend(MEASURES)
            inserted = True
    return "\n".join(out), inserted


def swap_node_url(reply: str, old_url: str, new_url: str) -> str:
    """Reuse path: replace the previous node's notice-page URL with the current
    node's. Whole-URL only (DE01 must not hit inside DE010). No-op unless both
    are known — an unmatched node keeps the reply verbatim."""
    reply = reply or ""
    if not old_url or not new_url or old_url == new_url:
        return reply
    pat = re.compile(re.escape(old_url) + r"(?![0-9A-Za-z.\-])|"
                     + re.escape(old_url) + r"(?=\.(?:\s|$))")
    return pat.sub(lambda _m: new_url, reply)

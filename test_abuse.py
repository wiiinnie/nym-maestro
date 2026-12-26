"""Tests for the abuse-reply feature.

Covers the pure drafting module (abuse.py) — case-id/IP extraction, complainant
matching, template rendering, case-id swap on reuse — and the store side
(abuse_cases CRUD, config key/value for the template) against a tmp DB, so
nothing touches the real maestro.db.

Run: python3 test_abuse.py
"""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import abuse  # noqa: E402
from store import Store  # noqa: E402

ok = fail = 0


def check(label, cond):
    global ok, fail
    if cond:
        ok += 1; print(f"  pass  {label}")
    else:
        fail += 1; print(f"  FAIL  {label}")


# -- case-id extraction --------------------------------------------------------
print("case-id extraction")
check("labelled 'Case ID <hex>'",
      abuse.extract_case_id("... regarding Case ID 7c188c8c3e9732e89c23 we ...")
      == "7c188c8c3e9732e89c23")
check("'Case #' with number",
      abuse.extract_case_id("Case #4711-B closed") == "4711-B")
check("'Ticket#' glued",
      abuse.extract_case_id("Ticket#ABC-12345 opened") == "ABC-12345")
check("'AbuseID:'",
      abuse.extract_case_id("AbuseID: 123456-789") == "123456-789")
check("'Ref:'",
      abuse.extract_case_id("Ref: 2026-08-0001") == "2026-08-0001")
check("bracketed subject ref",
      abuse.extract_case_id("Subject: [P-2026-99887] infringement") == "P-2026-99887")
check("bare long hex as fallback",
      abuse.extract_case_id("token deadbeefcafe1234 in body") == "deadbeefcafe1234")
check("'in case you need' does not match (no digit)",
      abuse.extract_case_id("in case you need anything, write us") == "")
check("labelled id wins over earlier bare hex",
      abuse.extract_case_id("hash deadbeefcafe1234, Case ID 99-ZZ-1") == "99-ZZ-1")
check("trailing punctuation stripped",
      abuse.extract_case_id("Case ID 7c188c8c3e9732e89c23.") == "7c188c8c3e9732e89c23")
check("empty input", abuse.extract_case_id("") == "")

# -- IP extraction -------------------------------------------------------------
print("ip extraction")
ips = abuse.extract_ips("seen from 203.0.113.9 and 10.0.0.5, also 203.0.113.9 again")
check("dedupes and keeps valid IPs", ips == ["203.0.113.9", "10.0.0.5"])
check("public sorts before private", ips[0] == "203.0.113.9")
check("octet >255 rejected", abuse.extract_ips("bogus 999.1.1.300") == [])
check("ipv6 extracted",
      "2001:db8::1" in abuse.extract_ips("addr 2001:db8:0:0:0:0:0:1 port 443"))
check("version strings don't count as IPs", abuse.extract_ips("nym-node 1.2.3") == [])

# -- complainant matching ------------------------------------------------------
print("complainant matching")
known = ["Paramount", "BREIN", "Sony Music"]
check("case-insensitive substring match",
      abuse.guess_complainant("on behalf of PARAMOUNT Global", known) == "Paramount")
check("longest name wins",
      abuse.guess_complainant("Sony Music Entertainment notice", ["Sony", "Sony Music"])
      == "Sony Music")
check("no match -> empty", abuse.guess_complainant("someone else", known) == "")

# -- provider matching / salutation -------------------------------------------
print("provider matching / salutation")
provs = ["OVH", "ATW", "netcup"]
check("provider matched from report head",
      abuse.guess_provider("ATW Internet Kft.\n\nDear Sir or Madam:\n...", provs) == "ATW")
check("provider no match -> empty", abuse.guess_provider("Hetzner Online", provs) == "")
check("swap 'Dear Sir or Madam,' -> new addressee",
      abuse.swap_salutation("Dear Sir or Madam,\n\nbody", "ATW")
      == "Dear ATW,\n\nbody")
check("swap legacy 'Hello,' greeting",
      abuse.swap_salutation("Hello,\n\nbody", "OVH") == "Dear OVH,\n\nbody")
check("only first salutation line touched",
      abuse.swap_salutation("Dear OVH,\n\nsay hello to Dear Leader\nDear X,", "ATW")
      .startswith("Dear ATW,\n\nsay hello"))
check("mid-line 'dear' untouched",
      abuse.swap_salutation("my dear friend wrote\n\nbody", "ATW")
      == "my dear friend wrote\n\nbody")
check("no addressee -> unchanged",
      abuse.swap_salutation("Hello,\n\nbody", "") == "Hello,\n\nbody")

# -- template rendering --------------------------------------------------------
print("template rendering")
r = abuse.render_reply(abuse.DEFAULT_TEMPLATE, "7c188c", "203.0.113.9", addressee="ATW")
check("addressee filled in", r.startswith("Dear ATW,"))
check("case id filled in", "Case ID 7c188c" in r)
check("ip filled in", "203.0.113.9" in r)
r_flat = " ".join(r.split())   # canon check ignores template line wrapping
for phrase in ("mere conduit", "do not select or modify the transmitted content",
               "operated by Hermes Blockchain Ventures",
               "complies with German and EU law",
               "no client data", "no logs", "rate limiting",
               "two-hop dVPN", "at least two separate hops",
               "route is selected by the client",
               "typically run by different, unrelated parties",
               "seriously", abuse.EXIT_POLICY_URL,
               "Per-client concurrency limit", "for both TCP and UDP",
               "BitTorrent", "new distinct TCP destinations",
               "Destination blocking"):
    check(f"canon point present: {phrase[:40]}", phrase in r_flat)
# the fan-out limiter is TCP-only — the template must not claim UDP for it
fanout = r_flat.split("Per-client destination limit", 1)[1].split("- Destination", 1)[0]
check("fan-out claim is TCP-only", "UDP" not in fanout and "TCP" in fanout)
check("no per-user wording", "per-user" not in r_flat.lower())
r2 = abuse.render_reply(abuse.DEFAULT_TEMPLATE, "", "")
check("missing addressee -> Dear Sir or Madam", r2.startswith("Dear Sir or Madam,"))
check("missing case id -> visible placeholder", abuse.CASE_ID_PLACEHOLDER in r2)
check("missing ip degrades readably", "listed in your report" in r2)
check("no unresolved {placeholders} left",
      "{case_id}" not in r and "{ip}" not in r and "{addressee}" not in r)

# -- case-id swap (the reuse path) --------------------------------------------
print("case-id swap")
old = abuse.render_reply(abuse.DEFAULT_TEMPLATE, "OLD-111", "203.0.113.9")
swapped = abuse.swap_case_id(old, "OLD-111", "NEW-222")
check("old id fully replaced", "OLD-111" not in swapped and "Case ID NEW-222" in swapped)
check("body otherwise identical",
      swapped.replace("NEW-222", "OLD-111") == old)
check("placeholder reply gets the id",
      "NEW-1" in abuse.swap_case_id(f"re {abuse.CASE_ID_PLACEHOLDER} ok", "", "NEW-1"))
noid = abuse.swap_case_id("a reply without any id", "GONE", "NEW-3")
check("reply without id gets one prefixed", noid.startswith("Case ID: NEW-3"))

# -- ip / node-url swap (reuse path; regression: HU02 draft kept OVH's IP) ----
print("ip swap")
prev = ("Thank you for forwarding notice X concerning 54.37.138.191.\n"
        "54.37.138.191 is ours; 154.37.138.191 and 54.37.138.1910 are not.")
s = abuse.swap_ip(prev, "54.37.138.191", "37.221.208.234")
check("ip swapped incl. sentence-final", "concerning 37.221.208.234." in s
      and s.count("37.221.208.234") == 2)
check("ip swap is whole-token", "154.37.138.191" in s and "54.37.138.1910" in s)
check("no new ip -> visible placeholder",
      abuse.swap_ip("concerning 54.37.138.191.", "54.37.138.191", "")
      == f"concerning {abuse.IP_PLACEHOLDER}.")
check("same / unknown old ip -> unchanged",
      abuse.swap_ip(prev, "54.37.138.191", "54.37.138.191") == prev
      and abuse.swap_ip(prev, "", "1.2.3.4") == prev)
check("v6 swap", abuse.swap_ip("ip 2001:db8::1, not 2001:db8::10", "2001:db8::1", "2001:db8::2")
      == "ip 2001:db8::2, not 2001:db8::10")
check("prior ips: ip column, bare ip in node_name, defanged, report",
      abuse.prior_ips({"ip": "", "node_name": "54[.]37[.]136[.]162",
                       "report_text": "IP: 198.51.100.7"})
      == ["54.37.136.162", "198.51.100.7"])
check("prior ips: node name alone yields none",
      abuse.prior_ips({"node_name": "HU02", "ip": "", "report_text": ""}) == [])
print("node-url swap")
A, B = "http://nym-exit-FR01.example.org", "http://nym-exit-HU02.example.org"
t = f"see {A} or {A}.\nnot {A}.sub.example or {A}x"
u = abuse.swap_node_url(t, A, B)
check("url swapped incl. sentence-final", u.startswith(f"see {B} or {B}.\n"))
check("url swap is whole-url", f"{A}.sub.example" in u and f"{A}x" in u)
check("unknown new url -> unchanged", abuse.swap_node_url(t, A, "") == t)

# -- measures refresh (every draft carries the current controls) ---------------
print("measures refresh")
OLD = """Dear OVH,

Intro paragraph mentioning 54.37.138.191.

To limit misuse of the service, the node enforces several layers of technical controls:

- Restrictive exit policy: outbound traffic is limited by the NymVPN exit policy (https://x), which blocks ports.
- Per-user connection rate limiting: the number of new connections any single user can open per second is capped; connections above that limit are dropped.
- Per-user destination limit: recently deployed, for both TCP and UDP. BitTorrent swarming.
- Destination blocking: we maintain a fleet-wide blocklist.

These controls are centrally managed.

For context, Paramount Global via Vobile.

Kind regards
"""
new, found = abuse.refresh_measures(OLD)
check("old control bullets found", found)
check("current measures inserted verbatim", "\n".join(abuse.MEASURES) in new)
check("old per-user / TCP+UDP fan-out claims gone",
      "Per-user" not in new and "recently deployed, for both TCP and UDP" not in new)
check("text around the bullets is word for word",
      new.split("\n- ")[0] == OLD.split("\n- ")[0]
      and new.split(abuse.MEASURES[-1], 1)[1] == OLD.split("fleet-wide blocklist.", 1)[1])
check("idempotent", abuse.refresh_measures(new) == (new, True))
tmpl_style = ("Regarding your report:\n\n- We are a mere conduit. We do not host\n"
              "  or store content.\n- We keep no logs.\n- We operate a tight exit\n"
              "  policy (x).\n- We operate rate limiting on this gateway.\n\nBye")
t2, f2 = abuse.refresh_measures(tmpl_style)
check("template-style: canon bullets kept, wrapped controls replaced",
      f2 and "- We are a mere conduit. We do not host\n  or store content.\n- We keep no logs.\n" in t2
      and "tight exit" not in t2 and "\n".join(abuse.MEASURES) + "\n\nBye" in t2)
check("no control bullets -> found=False, text unchanged",
      abuse.refresh_measures("Dear X,\n\n- We keep no logs.\n") == ("Dear X,\n\n- We keep no logs.\n", False))
check("default template already carries exactly MEASURES",
      abuse.refresh_measures(abuse.DEFAULT_TEMPLATE)[0] == abuse.DEFAULT_TEMPLATE)
prior24 = Path(sys.argv[1]).read_text() if len(sys.argv) > 1 else ""
if prior24:
    n24, f24 = abuse.refresh_measures(prior24)
    check("real stored reply refreshed", f24 and "concurrency limit" in n24
          and "Per-user" not in n24 and "For context, and with respect" in n24)

# -- store: abuse_cases CRUD + config -----------------------------------------
print("store")
schema = (ROOT / "schema.sql").read_text()
with tempfile.TemporaryDirectory() as td:
    db = os.path.join(td, "t.db")
    st = Store(db, schema)
    a = st.abuse_create({"case_id": "AAA-1", "complainant": "Paramount",
                         "provider": "OVH", "node_name": "AT01",
                         "ip": "203.0.113.9", "report_text": "rep A",
                         "reply_text": "reply A with AAA-1"})
    b = st.abuse_create({"case_id": "BBB-2", "complainant": "Paramount",
                         "provider": "ATW", "report_text": "rep B",
                         "reply_text": "reply B with BBB-2"})
    c = st.abuse_create({"case_id": "CCC-3", "complainant": "BREIN",
                         "provider": "OVH", "reply_text": "reply C"})
    rows = st.abuse_list()
    check("list newest first", [r["id"] for r in rows] == [c, b, a])
    check("q filter matches complainant",
          {r["id"] for r in st.abuse_list(q="Param")} == {a, b})
    check("q filter matches ip", [r["id"] for r in st.abuse_list(q="203.0.113")] == [a])
    latest = st.abuse_latest_for("paramount")
    check("latest_for is newest + case-insensitive",
          latest and latest["id"] == b and latest["case_id"] == "BBB-2")
    check("latest_for unknown -> None", st.abuse_latest_for("Nobody") is None)
    check("distinct complainants", st.abuse_distinct("complainant") == ["BREIN", "Paramount"])
    check("distinct providers", st.abuse_distinct("provider") == ["ATW", "OVH"])
    got = st.abuse_get(a)
    check("get returns full row", got["report_text"] == "rep A" and got["created_at"])
    check("delete works", st.abuse_delete(c) and st.abuse_get(c) is None)
    check("delete missing -> False", st.abuse_delete(9999) is False)
    # no_reuse: incident-specific replies are kept but never reused
    check("no_reuse defaults to 0", st.abuse_get(b)["no_reuse"] == 0)
    check("update sets flag only", st.abuse_update(b, no_reuse=True)
          and st.abuse_get(b)["no_reuse"] == 1 and st.abuse_get(b)["case_id"] == "BBB-2")
    check("reusable_only falls back to the older unflagged case",
          st.abuse_latest_for("Paramount", reusable_only=True)["id"] == a
          and st.abuse_latest_for("Paramount")["id"] == b)
    check("update sets case id only", st.abuse_update(b, case_id=" REF-9 ")
          and st.abuse_get(b)["case_id"] == "REF-9" and st.abuse_get(b)["no_reuse"] == 1)
    check("update missing -> False", st.abuse_update(9999, no_reuse=True) is False)
    # config (template storage)
    check("config default", st.get_config("abuse_reply_template", None) is None)
    st.set_config("abuse_reply_template", "custom {case_id}")
    check("config roundtrip", st.get_config("abuse_reply_template") == "custom {case_id}")
    st.set_config("abuse_reply_template", None)
    check("config None deletes", st.get_config("abuse_reply_template", "d") == "d")
    # migration path: an older DB without the table gets it via _ensure_columns
    st.db.execute("DROP TABLE abuse_cases")
    st.db.commit()
    st.close()
    st2 = Store(db, schema)
    check("existing DB grows abuse_cases table on open",
          st2.abuse_create({"complainant": "X", "reply_text": "r"}) >= 1)
    # DB from before no_reuse: the column is added, existing rows stay reusable
    st2.db.execute("ALTER TABLE abuse_cases DROP COLUMN no_reuse")
    st2.db.commit()
    st2.close()
    st3 = Store(db, schema)
    check("existing table grows no_reuse, old rows reusable",
          (st3.abuse_latest_for("X", reusable_only=True) or {}).get("no_reuse") == 0)
    st3.close()

# -- API: flag and case id through the real endpoints --------------------------
print("api")
os.environ["MAESTRO_DB"] = os.path.join(tempfile.mkdtemp(), "api.db")
for k in ("MAESTRO_POLL", "MAESTRO_NYX_POLL", "MAESTRO_HOSTER_POLL", "MAESTRO_ONWIRE_POLL",
          "MAESTRO_HISTORY_POLL"):
    os.environ[k] = "0"
from fastapi.testclient import TestClient  # noqa: E402
import app as appmod  # noqa: E402
with TestClient(appmod.app, base_url="http://127.0.0.1") as tc:
    B = "/api/abuse/cases"
    one = tc.post(B, json={"complainant": "Acme", "provider": "OVH", "no_reuse": True,
                           "reply_text": "ONE-OFF\n- Restrictive exit policy: x"}).json()
    check("create passes no_reuse through", one["no_reuse"] == 1)
    body = {"report_text": "report about 203.0.113.9", "complainant": "Acme"}
    d = tc.post("/api/abuse/draft", json=body).json()
    check("flagged reply not reused: template, provider still remembered",
          "ONE-OFF" not in d["reply"] and d["prior_id"] is None
          and "don't reuse" in d["source"] and d["provider"] == "OVH")
    r = tc.patch(f"{B}/{one['id']}", json={"case_id": "REF-1"})
    check("patch case id keeps flag and reply", r.status_code == 200
          and r.json()["case_id"] == "REF-1" and r.json()["no_reuse"] == 1
          and r.json()["reply_text"] == one["reply_text"])
    tc.patch(f"{B}/{one['id']}", json={"no_reuse": False})
    d = tc.post("/api/abuse/draft", json=body).json()
    check("unflagged reply is reused again", d["prior_id"] == one["id"] and "ONE-OFF" in d["reply"])
    check("patch: empty -> 400, unknown case -> 404",
          tc.patch(f"{B}/{one['id']}", json={}).status_code == 400
          and tc.patch(f"{B}/9999", json={"no_reuse": True}).status_code == 404)
    check("list exposes no_reuse", tc.get(B).json()["cases"][0]["no_reuse"] == 0)

# node notice url: http only, line vanishes without a matched node
URL = abuse.node_notice_url(" nym-exit-xx01.example.org ")
check("node url is plain http (443 belongs to the bridge)",
      URL == "http://nym-exit-xx01.example.org" and abuse.node_notice_url("") == "")
rn = abuse.render_reply(abuse.DEFAULT_TEMPLATE, "C-1234", "203.0.113.9", node_url=URL)
check("matched node: notice sentence carries the url",
      "is available at http://nym-exit-xx01.example.org\n\nRegarding your report:" in rn
      and "{node_url}" not in rn and "https://nym-exit" not in rn)
r0 = abuse.render_reply(abuse.DEFAULT_TEMPLATE, "C-1234", "203.0.113.9")
check("unmatched ip: the whole notice line is dropped, no hole, no double blank line",
      "{node_url}" not in r0 and "public notice" not in r0
      and "EU law.\n\nRegarding your report:" in r0 and "\n\n\n" not in r0)
check("the rest of the reply is identical with and without the notice line",
      rn.replace("A public notice identifying this server as a Nym exit gateway, together with "
                 "the complete list of our gateway IP addresses, is available at "
                 "http://nym-exit-xx01.example.org\n\n", "") == r0)
check("a custom template without the placeholder is untouched",
      abuse.render_reply("Dear {addressee},\ncase {case_id}\n", "X-99", "", node_url=URL)
      == "Dear Sir or Madam,\ncase X-99\n")
check("canon survives the new sentence",
      all(k in rn for k in ("mere conduit", "Hermes Blockchain Ventures", "no logs",
                            "exit policy", "rate limiting", "seriously")))

print(f"\n{ok} passed, {fail} failed")
sys.exit(1 if fail else 0)

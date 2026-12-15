"""Receiver-side verification of the two published, fictional ARTEX WAF logs.

Read only the pinned JSON data. No framework code, network targets, approval
changes, allowlists or labels for the incident classifier are involved.
"""
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
import tempfile
from urllib.parse import urlsplit
from urllib.request import urlopen


REVISION = "64b5e5dee50bf027015aaad75b4380ca17df086b"
BASE = f"https://raw.githubusercontent.com/BaaRai/ARTEX/{REVISION}/docs/examples/"
FILES = {
    "assessment-run.json": "feb03efc15c0752a1884385850df8670aacfbe67cb54e772444ecf675a380bb7",
    "assessment-waf-events.json": "4347336ce37e53debbe389c5398307502acb5d6eb47f4687b724af17b7a2a80b",
}
MARKER = "a41c-net-082"


def load(name, local):
    with (local.joinpath(name).open("rb") if local else urlopen(BASE + name, timeout=30)) as stream:
        raw = stream.read(16385)
    if len(raw) > 16384 or hashlib.sha256(raw).hexdigest() != FILES[name]:
        raise ValueError(f"unverified fixture {name}")
    return json.loads(raw)


def instant(ts):
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")


def in_scope(plan, row):
    return (row.get("source") == plan["source"] and row.get("origin") == plan["origin"]
            and instant(plan["start_utc"]) <= instant(row["time"]) < instant(plan["end_utc"]))


def comparison(plan, rows, marked):
    # Only an unambiguous ID from the same receiver can corroborate an event.
    # An alert is never dismissed on the basis of this offline comparison.
    planned = Counter(r["request_id"] for r in plan["requests"])
    received = Counter(r["request_id"] for r in rows if r.get("source") == plan["source"])
    details = {r["request_id"]: (r["method"], r["target"]) for r in plan["requests"]}
    corroborated, scoped = [], []
    for row in rows:
        key = row["request_id"]
        if not in_scope(plan, row):
            continue
        if key in marked:
            scoped.append(key)
        if (key and planned[key] == received[key] == 1
                and details[key] == (row["method"], row["target"])):
            corroborated.append(key)
    return dict(marker=sorted(marked), marker_in_scope=sorted(scoped),
                corroborated=sorted(corroborated),
                uncorroborated_markers=sorted(set(marked) - set(corroborated)),
                without_marker=sorted(set(corroborated) - set(marked)))


def normalized(row):
    # No IPs in the receiver JSON. Do not invent them or treat a blocked
    # request as an attack signature. The original Challenge is distinct.
    outcome = {"Allow": "allow", "Block": "deny", "Challenge": "challenge"}[row["action"]]
    return dict(ts=instant(row["time"]).isoformat(" ", timespec="milliseconds"),
                node=urlsplit(row["origin"]).hostname, source="lab.waf", source_class="waf",
                session_id=row["request_id"], action="http.request", outcome=outcome,
                object=row["method"] + " " + row["target"],
                attrs={"user_agent": row["user_agent"]} if row["user_agent"] else {})


def prepare(directory, local, engine, summary):
    plan = load("assessment-run.json", local)
    rows = load("assessment-waf-events.json", local)
    # Check each event with the actual ARGUS detector first. Grouped incidents
    # do not expose event IDs in the pseudonymised decision export.
    marked = []
    with (directory / "events.ndjson").open("x") as observations:
        for row in sorted(rows, key=lambda x: instant(x["time"])):
            line = json.dumps(normalized(row), separators=(",", ":")) + "\n"
            observations.write(line)
            with tempfile.TemporaryDirectory(dir=directory) as tmp:
                one = Path(tmp)
                (one / "events.ndjson").write_text(line)
                if MARKER in summary(one, engine):
                    marked.append(row["request_id"])
    check = comparison(plan, rows, marked)
    if check != dict(marker=["W01", "W02", "W04", "W05", "W06"], marker_in_scope=["W01", "W02", "W04"],
                     corroborated=["W01", "W02", "W03"], uncorroborated_markers=["W04", "W05", "W06"],
                     without_marker=["W03"]):
        raise ValueError("unexpected ARTEX WAF exercise result")
    (directory / "assessment.json").write_text(json.dumps(check, indent=2) + "\n")
    return [dict(file=name, url=BASE + name, sha256=digest, synthetic=True,
                 records=len(rows) if name == "assessment-waf-events.json" else 0,
                 retained=len(rows) if name == "assessment-waf-events.json" else 0)
            for name, digest in FILES.items()]

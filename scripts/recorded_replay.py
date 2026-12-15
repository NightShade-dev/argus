#!/usr/bin/env python3
"""Replay recorded Sysmon telemetry or the ARTEX WAF exercise through ARGUS offline.

Only pinned captures are accepted. Nothing from a capture is executed.
The only files retained are a reduced, allowlisted event stream, the model
inputs for rule hits (no labels) and aggregate counts with provenance.
"""
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
from urllib.request import urlopen
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[1]
ATOMIC = ("https://media.githubusercontent.com/media/splunk/attack_data/"
          "1ab5319331778dda9070637eb5221225dfec853b/datasets/attack_techniques/"
          "T1003.001/atomic_red_team/")
CALDERA = ("https://raw.githubusercontent.com/OTRF/Security-Datasets/"
           "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87/datasets/compound/windows/apt3/"
           "caldera_attack_evals_round1_day1_2019-10-20201108.tar.gz")
MEMBER = "caldera_attack_evals_round1_day1_2019-10-20201108.json"
CAPTURES = {
    "windows-sysmon.log": (ATOMIC + "windows-sysmon.log",
                            "a1905850598f1e943708c3329190e29c6cb046389c1575cb2afd6369b5f269f1"),
    "windows-sysmon_creddump.log": (ATOMIC + "windows-sysmon_creddump.log",
                                     "a37b69dce32eaff6b5c1fdb4bb9cbea6dec78a4fbd22cd41362ab0e377f075ef"),
    "createdump_windows-sysmon.log": (ATOMIC + "createdump_windows-sysmon.log",
                                       "b898327b2b446ba63c13934d50c899eb4b2ee2c722a7c6c4a1dae6c515720001"),
    "caldera-logs.tar.gz": (CALDERA, "37d2f27f2c4fa35fa1cda926fa5b1a45497777107dd33ba04f03e0613a09636f"),
}
CHANNEL = "Microsoft-Windows-Sysmon/Operational"
MAX_BYTES = 64 << 20


def checked_copy(source, file, digest):
    h = hashlib.sha256()
    size = 0
    while chunk := source.read(1024 * 1024):
        size += len(chunk)
        if size > MAX_BYTES:
            raise ValueError("capture too large")
        file.write(chunk)
        h.update(chunk)
    if h.hexdigest() != digest:
        raise ValueError("wrong SHA-256, refusing to parse recording")
    file.seek(0)


def xml_records(file):
    for group in re.finditer(rb"<Event .*?</Event>", file.read(), re.S):
        doc = ET.fromstring(group[0])
        sys = doc.find("{*}System")
        if sys.findtext("{*}EventID") != "10" or sys.findtext("{*}Channel") != CHANNEL:
            yield None
            continue
        data = {x.get("Name"): x.text or "" for x in doc.findall("{*}EventData/{*}Data")}
        yield sys.findtext("{*}Computer"), sys.findtext("{*}EventRecordID"), data


def json_records(file):
    # No extraction, filenames or links from the archive are never used as paths.
    with tarfile.open(fileobj=file, mode="r|gz") as archive:
        member = archive.next()
        if not member or not member.isfile() or member.name != MEMBER or member.size > 256 << 20:
            raise ValueError("unexpected recording archive")
        with archive.extractfile(member) as records:
            for raw in records:
                w = json.loads(raw)["winlog"]
                if w["event_id"] != 10 or w.get("channel") != CHANNEL:
                    yield None
                    continue
                yield w["computer_name"], str(w["record_id"]), w["event_data"]
        if archive.next() is not None:
            raise ValueError("unexpected additional member")


class Reducer:
    def __init__(self):
        self.seen = set()
        self.hosts = {}
        self.processes = {}

    def reduce(self, group, record):
        host, number, data = record
        if not host or not number:
            raise ValueError("missing recording identity")
        time = data["UtcTime"]
        if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}", time):
            raise ValueError("expected Sysmon UTC milliseconds")
        datetime.fromisoformat(time)
        node = self.hosts.setdefault((group, host.lower()), len(self.hosts) + 1)
        process = data["SourceProcessGUID"].lower()
        identity = (node, number, time, process, data["TargetProcessGUID"].lower(),
                    str(data["SourceThreadId"]), data["GrantedAccess"])
        if identity in self.seen:
            return None
        self.seen.add(identity)
        actor = self.processes.setdefault((node, process), len(self.processes) + 1)
        parts = data["SourceImage"].lower().split("\\")[:-1]
        folder = next((p for p in reversed(parts) if p in ("temp", "downloads", "appdata")), "other")
        target = data["TargetImage"].lower().split("\\")[-1]
        return dict(ts=time, node=f"lab-{node}", source="lab.sysmon", source_class="edr",
                    actor_name=f"process-{actor}", actor_kind="process", action="process.access",
                    outcome="unknown", object=folder,
                    attrs={"name": "lsass.exe" if target == "lsass.exe" else "other"})


def prepare(directory, local):
    reducer = Reducer()
    summary = []
    events = []
    for name, (url, digest) in CAPTURES.items():
        stats = dict(file=name, url=url, sha256=digest, records=0, process_access=0, duplicates=0, retained=0)
        with tempfile.TemporaryFile() as copy:
            with (local.joinpath(name).open("rb") if local else urlopen(url, timeout=90)) as stream:
                checked_copy(stream, copy, digest)
            caldera = url == CALDERA
            for record in (json_records if caldera else xml_records)(copy):
                stats["records"] += 1
                if record is None:
                    continue
                stats["process_access"] += 1
                event = reducer.reduce("caldera" if caldera else "atomic", record)
                if event is None:
                    stats["duplicates"] += 1
                    continue
                stats["retained"] += 1
                events.append(event)
        summary.append(stats)
    with (directory / "events.ndjson").open("x") as output:
        for event in sorted(events, key=lambda x: x["ts"]):
            print(json.dumps(event, separators=(",", ":")), file=output)
    return summary


def summary(directory, engine):
    command = [engine, "rules", "test", "--dir", ROOT / "rules", "--replay",
               directory / "events.ndjson", "--summary"]
    return json.loads(subprocess.check_output(command, env={**os.environ, "ARGUS_SHIPPED_DIR": str(ROOT)}))


def replay(directory, engine):
    decisions = directory / "decisions.jsonl"
    with decisions.open("xb") as output:
        subprocess.run([engine, "rules", "test", "--dir", ROOT / "rules", "--replay",
                        directory / "events.ndjson", "--decisions"], check=True, stdout=output,
                       env={**os.environ, "ARGUS_SHIPPED_DIR": str(ROOT)})
    hits = summary(directory, engine)
    for stats in hits.values():
        stats.update(incidents=0, latest_snapshot_events=0)
    with decisions.open() as stream:
        for line in stream:
            row = json.loads(line)
            if row["origin"] != "replay":
                raise ValueError("unexpected replay output")
            stats = hits[row["rule"]]
            stats["incidents"] += 1
            stats["latest_snapshot_events"] += row["events"]
    return hits


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="directory with the pinned files")
    source.add_argument("--download", action="store_true", help="read pinned public data over HTTPS")
    parser.add_argument("--artex", action="store_true", help="use two synthetic WAF exercise files instead of Sysmon")
    parser.add_argument("--engine", type=Path, required=True, help="local ARGUS engine binary")
    parser.add_argument("--output", type=Path, required=True, help="new directory outside the checkout")
    args = parser.parse_args()
    output = args.output.resolve()
    if output == ROOT or ROOT in output.parents or output.exists():
        parser.error("--output must be a new directory outside the checkout")
    os.umask(0o077)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        dest = Path(temp) / "replay"
        dest.mkdir()
        if args.artex:
            import artex_replay
            sources = artex_replay.prepare(dest, args.input, args.engine.resolve(), summary)
        else:
            sources = prepare(dest, args.input)
        hits = replay(dest, args.engine.resolve())
        result = dict(origin="replay", human_labels=0, sources=sources, hits=hits)
        (dest / "manifest.json").write_text(json.dumps(result, indent=2) + "\n")
        dest.rename(output)
    print(json.dumps({"events": sum(s["retained"] for s in sources), "hits": hits}))


if __name__ == "__main__":
    main()

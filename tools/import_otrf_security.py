"""Turn a public OTRF recording into a behaviour-test case for the Kusto emulator.

Every Security-channel event in the recording becomes a SecurityEvent row,
not just the attack events, so the case also checks that the rest of the
recording's real noise produces no extra result rows. Only columns declared
in schemas/tables.json are kept. Times are rewritten relative to "now",
keeping the original spacing, with the last event five minutes ago, so the
rule's ago() window sees the whole recording.

The recordings come from OTRF Security-Datasets (MIT) and are pinned by
commit and SHA-256 in soc-homelab's public-replay manifest; only the derived
rows are committed here.

Usage:
    python tools/import_otrf_security.py RECORDING.json OUT.json --description TEXT \
        [--expect-rows N] [--expect KEY=VALUE ...]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
COLUMNS = json.loads((ROOT / "schemas" / "tables.json").read_text(encoding="utf-8"))["tables"]["SecurityEvent"]


def to_row(event: dict, offset: dt.timedelta) -> dict:
    row = {}
    for col in COLUMNS:
        if col in event and event[col] not in (None, ""):
            row[col] = event[col]
    row["Computer"] = event.get("Hostname", "")
    row["Channel"] = "Security"
    if event.get("SubjectUserName"):
        row["Account"] = f"{event.get('SubjectDomainName', '')}\\{event['SubjectUserName']}"
    seconds = int(offset.total_seconds())
    row["TimeGenerated"] = f"-{seconds}s"
    row["Type"] = "SecurityEvent"
    return row


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("recording", type=pathlib.Path)
    parser.add_argument("out", type=pathlib.Path)
    parser.add_argument("--description", required=True)
    parser.add_argument("--source", required=True, help="recording id and licence, for provenance")
    parser.add_argument("--expect-rows", type=int)
    parser.add_argument("--expect", action="append", default=[], help="KEY=VALUE that must appear in a result row")
    args = parser.parse_args()

    events = []
    for line in args.recording.read_text(encoding="utf-8").splitlines():
        if line.strip():
            event = json.loads(line)
            if str(event.get("Channel", "")).lower() == "security" and event.get("@timestamp"):
                events.append(event)
    times = [dt.datetime.fromisoformat(e["@timestamp"].replace("Z", "+00:00")) for e in events]
    last = max(times)
    rows = [to_row(e, last - t + dt.timedelta(minutes=5)) for e, t in zip(events, times)]

    case: dict = {"description": args.description, "source": args.source, "tables": {"SecurityEvent": rows}}
    if args.expect_rows is not None or args.expect:
        expect: dict = {}
        if args.expect_rows is not None:
            expect["rows"] = args.expect_rows
        if args.expect:
            contains = {}
            for item in args.expect:
                key, value = item.split("=", 1)
                contains[key] = int(value) if value.isdigit() else value
            expect["contains"] = contains
        case["expect"] = expect
    args.out.write_text(json.dumps(case, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{args.out}: {len(rows)} SecurityEvent rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

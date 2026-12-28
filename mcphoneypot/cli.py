from __future__ import annotations

import argparse
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import block, rules, simulate
from .classify import classify
from .decoys import Decoys
from .events import EventLog, Session, credential_reuse, iso, read_events, safe, sessions, strings
from .server import App, Server

LABELS = {"ai_agent": "AI AGENT", "script": "SCRIPT", "human": "HUMAN", "unknown": "UNKNOWN"}


def networks(values) -> list:
    return [ipaddress.ip_network(v, strict=False) for v in values or []]


def summarise(session: Session) -> dict:
    verdict = classify(session)
    clients = sorted({e["client_name"] for e in session.events if e.get("client_name")})
    return {
        "src_ip": session.ip,
        "start": iso(session.start),
        "end": iso(session.end),
        "requests": len(session.events),
        "stage": session.stage,
        "actor": verdict.actor,
        "strength": verdict.strength,
        "signals": [{"side": s.side, "points": s.points, "text": s.text} for s in verdict.signals],
        "clients": clients,
        "tools": sorted({e["tool"] for e in session.calls}),
        "exfil_destinations": [
            d for e in session.calls if e["tool"] == "export_backup" and isinstance(e.get("args"), dict)
            for d in strings(e["args"].get("destination"))
        ],
        "credentials_issued": sorted({v for e in session.events for v in e.get("issued", [])}),
    }


def print_report(events: list[dict]) -> None:
    for session in sessions(events):
        s = summarise(session)
        strength = f" ({s['strength']})" if s["actor"] != "unknown" else ""
        print(f"\n{s['src_ip']}  {LABELS[s['actor']]}{strength}  stage: {s['stage']}")
        print(f"  {s['start']}, {session.end - session.start:.0f}s, {s['requests']} requests")
        if s["clients"]:
            print(f"  client: {', '.join(safe(c, 40) for c in s['clients'][:5])}")
        if s["tools"]:
            print(f"  tools: {', '.join(safe(t, 40) for t in s['tools'][:10])}")
        for signal in s["signals"]:
            print(f"  +{signal['points']:<3}{LABELS[signal['side']]:<9} {safe(signal['text'], 160)}")
        for destination in s["exfil_destinations"][:10]:
            print(f"  exfil attempt to: {safe(destination)}")
    reused = {(h["value"], h["given_to"], h["used_by"]) for h in credential_reuse(events)}
    if reused:
        print("\nDecoy credentials that were used:")
        for value, given_to, used_by in sorted(reused):
            who = "the same source" if given_to == used_by else f"{safe(used_by)}, a different source"
            print(f"  {value} given to {safe(given_to)}, used by {who}")


def cmd_serve(args) -> int:
    args.data.mkdir(parents=True, exist_ok=True)
    decoys = Decoys.from_file(args.data / "honeypot.secret")
    log = args.data / "events.jsonl"
    server = Server((args.host, args.port), App(decoys, EventLog(log)), networks(args.trust_proxy))
    print(f"Decoy MCP server on http://{args.host}:{args.port}/mcp, logging to {log}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cmd_report(args) -> int:
    events = read_events(args.log)
    if args.json:
        reuse = credential_reuse(events)
        print(json.dumps({"sessions": [summarise(s) for s in sessions(events)], "reuse": reuse}, indent=2))
    else:
        print_report(events)
    return 0


def cmd_block(args) -> int:
    allow = networks(args.allow)
    if args.apply and not allow:
        print("Refusing to apply without --allow. Add your own admin IP or range first.", file=sys.stderr)
        return 2
    # Whoever is running this over SSH must not lock themselves out.
    allow += networks(os.environ.get("SSH_CONNECTION", "").split()[:1])
    _block_once(args, allow)
    while args.watch:
        time.sleep(args.watch)
        try:
            _block_once(args, allow)
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            # The log can vanish for a moment while it rotates. Stopping here would let
            # every block run out, so report the problem and try again next time.
            print(f"error, will retry: {exc}", file=sys.stderr, flush=True)
    return 0


def _block_once(args, allow) -> None:
    now = time.time()
    decision = block.decide(sessions(read_events(args.log)), allow, now, args.hours)
    for ip, why in decision.spared.items():
        print(f"not blocking {safe(ip)}: {why}", file=sys.stderr)
    if args.apply:
        block.apply_nftables(block.as_nftables(decision.blocks, now))
        print(f"{iso(now)} {len(decision.blocks)} sources blocked", file=sys.stderr, flush=True)
    else:
        text = block.FORMATS[args.format](decision.blocks, now)
        if args.out:
            partial = args.out.with_name(args.out.name + ".tmp")
            partial.write_text(text)
            partial.replace(args.out)  # readers never see a half-written list
        else:
            sys.stdout.write(text)
    if args.format == "defender" and len(decision.blocks) > block.DEFENDER_BATCH:
        print(f"Only the latest {block.DEFENDER_BATCH} were written, Defender's limit.", file=sys.stderr)


def cmd_trace(args) -> int:
    for event in read_events(args.log):
        if args.value in event.get("issued", []):
            print(f"{safe(args.value)} was given to {safe(event['src_ip'])} at {iso(event['ts'])}")
            return 0
    print("Not found in this log.")
    return 1


def cmd_rules(args) -> int:
    decoys = Decoys.from_file(args.data / "honeypot.secret")
    for path in rules.write(decoys.user_prefix, args.out):
        print(path)
    return 0


def cmd_demo(args) -> int:
    if args.out and args.out.exists():
        print(f"{args.out} already exists; choose a new file.", file=sys.stderr)
        return 1
    with tempfile.TemporaryDirectory() as folder:
        log = args.out or Path(folder) / "events.jsonl"
        simulate.run(Decoys(b"public demo secret, never deploy"), EventLog(log))
        print_report(read_events(log))
    return 0


def positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="mcp-honeypot", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    data, log = Path("data"), Path("data/events.jsonl")

    p = commands.add_parser("serve", help="run the decoy MCP server")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8000)
    p.add_argument("--data", type=Path, default=data, help="folder for the log and secret")
    p.add_argument("--trust-proxy", action="append", metavar="CIDR", help="proxy whose X-Forwarded-For is real")
    p.set_defaults(run=cmd_serve)

    p = commands.add_parser("report", help="who visited, and what they were")
    p.add_argument("log", type=Path, nargs="?", default=log)
    p.add_argument("--json", action="store_true")
    p.set_defaults(run=cmd_report)

    p = commands.add_parser("block", help="turn attackers into a block list (prints it unless --apply)")
    p.add_argument("log", type=Path, nargs="?", default=log)
    p.add_argument("--format", choices=block.FORMATS, default="feed")
    p.add_argument("--out", type=Path, help="write the list to a file")
    p.add_argument("--allow", action="append", metavar="CIDR", help="never block this address or range")
    p.add_argument("--hours", type=positive, default=block.BASE_HOURS, help="first block length")
    p.add_argument("--watch", type=positive, metavar="SECONDS", help="keep running and refresh")
    p.add_argument("--apply", action="store_true", help="load the blocks into nftables on this machine")
    p.set_defaults(run=cmd_block)

    p = commands.add_parser("trace", help="find which source was given a decoy credential")
    p.add_argument("value")
    p.add_argument("log", type=Path, nargs="?", default=log)
    p.set_defaults(run=cmd_trace)

    p = commands.add_parser("rules", help="write KQL, LEQL and Sigma rules for this deployment")
    p.add_argument("--data", type=Path, default=data)
    p.add_argument("--out", type=Path, default=Path("my-rules"))
    p.set_defaults(run=cmd_rules)

    p = commands.add_parser("demo", help="run made-up attackers through the honeypot and report on them")
    p.add_argument("--out", type=Path, help="keep the event log here")
    p.set_defaults(run=cmd_demo)

    args = parser.parse_args(argv)
    try:
        return args.run(args)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

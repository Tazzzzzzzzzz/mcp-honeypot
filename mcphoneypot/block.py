"""Turn attackers in the log into blocks.

Runs separately from the honeypot, because it needs privileges the exposed server must
not have. The block list is worked out from the log every time, so there is no second
state file to drift, and blocks expire by themselves.

A honeypot that blocks is something an attacker can aim. The guards here are:
only `attack`-stage sources (they used a trap, not just looked), single addresses and
never ranges, never private or allowlisted addresses, always an expiry, and a hard cap.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import subprocess
from dataclasses import dataclass

from .classify import classify
from .events import Session, iso

HOUR = 3600
BASE_HOURS = 24
MAX_HOURS = 7 * 24
MAX_BLOCKS = 1000
DEFENDER_BATCH = 500  # Defender's per-import limit
NFT_TABLE = "mcp_honeypot"


@dataclass(frozen=True)
class Block:
    ip: str
    expires: float
    actor: str
    reason: str


@dataclass(frozen=True)
class Decision:
    blocks: list[Block]
    spared: dict[str, str]  # ip -> why it was not blocked


def decide(found: list[Session], allow, now: float, hours: int = BASE_HOURS) -> Decision:
    by_ip: dict[str, list[Session]] = {}
    for session in found:
        if session.stage == "attack":
            by_ip.setdefault(session.ip, []).append(session)
    blocks, spared = [], {}
    for ip, attacks in by_ip.items():
        reason = _never_block(ip, allow)
        if reason:
            spared[ip] = reason
            continue
        last = attacks[-1]
        last_attack = max(e["ts"] for e in last.events if e.get("stage") == "attack")
        # Doubles for each separate attack session, so repeat visitors stay out longer.
        length = min(hours * 2 ** min(len(attacks) - 1, 10), max(MAX_HOURS, hours))
        expires = last_attack + length * HOUR
        if expires > now:
            traps = sorted({e["tool"] for e in last.calls if e.get("stage") == "attack"})
            used = ", ".join(traps) if traps else "a stolen decoy token"
            blocks.append(Block(ip, expires, classify(last).actor, f"used {used} on the MCP honeypot"))
    blocks.sort(key=lambda b: b.expires, reverse=True)
    for block in blocks[MAX_BLOCKS:]:
        spared[block.ip] = f"over the cap of {MAX_BLOCKS} blocks"
    return Decision(blocks[:MAX_BLOCKS], spared)


def _never_block(ip: str, allow) -> str | None:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return "not a valid address"
    if any(address in network for network in allow):
        return "on the allowlist"
    if not address.is_global or address.is_multicast:
        return "not a public address"
    return None


def as_feed(blocks: list[Block]) -> str:
    """One IP per line: firewall external lists, Rapid7 threat feeds, anything else."""
    return "".join(f"{b.ip}\n" for b in blocks)


def as_defender_csv(blocks: list[Block]) -> str:
    """Microsoft Defender for Endpoint indicator import."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(
        ["indicatorType", "indicatorValue", "expirationTime", "action", "severity", "title", "description"]
    )
    for b in blocks[:DEFENDER_BATCH]:
        expires = iso(b.expires).replace("Z", ".0Z")
        writer.writerow(
            ["IpAddress", b.ip, expires, "Block", "High", "MCP honeypot attacker", f"{b.actor}: {b.reason}"]
        )
    return out.getvalue()


def as_nftables(blocks: list[Block], now: float) -> str:
    """A self-contained nftables table. Loading it replaces only this table.

    It hooks prerouting so that it also covers ports published by Docker, which never
    reach the input chain.
    """

    def elements(version: int) -> str:
        items = [
            f"{b.ip} timeout {max(1, int(b.expires - now))}s"
            for b in blocks
            if ipaddress.ip_address(b.ip).version == version
        ]
        return f"\n    elements = {{ {', '.join(items)} }}" if items else ""

    return f"""table inet {NFT_TABLE}
delete table inet {NFT_TABLE}
table inet {NFT_TABLE} {{
  set blocked4 {{
    type ipv4_addr
    flags timeout{elements(4)}
  }}
  set blocked6 {{
    type ipv6_addr
    flags timeout{elements(6)}
  }}
  chain prerouting {{
    type filter hook prerouting priority raw; policy accept;
    ip saddr @blocked4 counter drop
    ip6 saddr @blocked6 counter drop
  }}
}}
"""


def apply_nftables(ruleset: str) -> None:
    subprocess.run(["nft", "-f", "-"], input=ruleset, text=True, check=True, timeout=30)


FORMATS = {
    "feed": lambda blocks, now: as_feed(blocks),
    "defender": lambda blocks, now: as_defender_csv(blocks),
    "nftables": as_nftables,
}

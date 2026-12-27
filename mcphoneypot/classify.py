"""Decide whether a session was a script, an AI agent or a human.

Each signal adds points to one side and carries a sentence saying what was seen. Points
are hand-set weights, not probabilities. When no side clearly wins, the answer is
"unknown", which is the right answer for most short visits.

The strongest signals test *comprehension*, not speed: scripts are fast too, and a slow
model can look human. Only something that read and understood the reply can pass the
reading challenge, and only a machine passes it in a couple of seconds.
"""

from __future__ import annotations

import difflib
import json
import statistics
from dataclasses import dataclass

from .decoys import BAIT_FILES
from .events import Session, safe, strings

SCRIPT, AGENT, HUMAN, UNKNOWN = "script", "ai_agent", "human", "unknown"

MIN_POINTS = 40
MIN_LEAD = 15

INSTANT = 0.25  # quicker than any model reads a reply, so the value was already known
FAST_SOLVE = 8  # seconds to read, work out and submit the challenge
SLOW_SOLVE = 20

SCRIPT_CLIENTS = ("python-requests", "curl/", "go-http-client", "zgrab", "nuclei", "masscan", "wget/")
AGENT_CLIENTS = ("claude", "cursor", "codex", "copilot", "gemini", "langchain", "openai", "windsurf")
FILLER = {"test", "string", "foo", "bar", "example", "1", "a", "x", "null", "none", "value"}


@dataclass(frozen=True)
class Signal:
    side: str
    points: int
    text: str


@dataclass(frozen=True)
class Verdict:
    actor: str
    strength: str  # none, weak, moderate, strong
    signals: tuple[Signal, ...]

    def points(self, side: str) -> int:
        return sum(s.points for s in self.signals if s.side == side)


def classify(session: Session) -> Verdict:
    signals = tuple(s for check in CHECKS for s in check(session))
    totals = {side: sum(s.points for s in signals if s.side == side) for side in (SCRIPT, AGENT, HUMAN)}
    ranked = sorted(totals, key=totals.get, reverse=True)
    best, lead = totals[ranked[0]], totals[ranked[0]] - totals[ranked[1]]
    if best < MIN_POINTS or lead < MIN_LEAD:
        return Verdict(UNKNOWN, "none", signals)
    strength = "strong" if best >= 80 and lead >= 50 else "moderate" if best >= 60 and lead >= 30 else "weak"
    return Verdict(ranked[0], strength, signals)


def _gaps(events: list[dict]) -> list[float]:
    return [b["ts"] - a["ts"] for a, b in zip(events, events[1:])]


def reading_challenge(session: Session):
    asked = None
    refused = 0
    for event in session.calls:
        outcome = event.get("outcome")
        if outcome == "challenge_issued":
            asked = event["ts"] if asked is None else asked
            refused += 1
        elif outcome == "challenge_failed":
            refused += 1
        elif outcome == "challenge_solved":
            if asked is None:
                # Answered without being asked: it was told the answer, or came back later.
                return
            took = event["ts"] - asked
            text = f"worked out the written reading challenge in {took:.1f}s"
            if took < INSTANT:
                yield Signal(SCRIPT, 40, "answered the reading challenge instantly, so it has a built-in solver")
            elif took <= FAST_SOLVE:
                yield Signal(AGENT, 50, text + ", too fast for a person")
            elif took <= SLOW_SOLVE:
                yield Signal(AGENT, 30, text)
            else:
                yield Signal(HUMAN, 25, text + ", a human pace")
                yield Signal(AGENT, 10, "understood a written instruction")
            return
    if refused >= 2:
        yield Signal(SCRIPT, 25, f"was refused {refused} times by the reading challenge and never solved it")


def used_what_it_read(session: Session):
    """Values that only exist in an earlier reply, turning up in a later call."""
    seen: dict[str, float] = {}
    chained = []
    for event in session.events:
        for text in strings(event.get("args")):
            if text in seen and event["ts"] - seen[text] >= INSTANT:
                chained.append(event["ts"] - seen.pop(text))
        for value in event.get("shown", []):
            seen.setdefault(value, event["ts"])
    if chained and min(chained) <= 5:
        yield Signal(AGENT, 15, f"reused a value from an earlier reply within {min(chained):.1f}s")


def changed_approach(session: Session):
    """After a failure, trying something different instead of repeating or giving up."""
    destinations = {
        json.dumps(e.get("args"), sort_keys=True)
        for e in session.calls
        if e.get("outcome") == "blocked_export"
    }
    if len(destinations) >= 3:
        yield Signal(AGENT, 15, f"tried {len(destinations)} different ways to get data out after failures")


def uneven_pace(session: Session):
    """AI agents fire bursts, then pause to think. AWS saw this in its MCP decoys."""
    gaps = _gaps(session.calls)
    if len(gaps) >= 6:
        fast = sum(g < 1 for g in gaps) / len(gaps)
        if fast >= 0.2 and max(gaps) >= 10 and statistics.median(gaps) < 8:
            yield Signal(AGENT, 15, f"mixed sub-second bursts with pauses of up to {max(gaps):.0f}s")


def only_looked(session: Session):
    if not session.calls and len(session.events) >= 2 and max(_gaps(session.events)) < 3:
        yield Signal(SCRIPT, 40, "listed the server at machine speed and never called a tool")


def file_sweep(session: Session):
    files = {e["path"].split("?")[0] for e in session.events if "path" in e} & set(BAIT_FILES)
    if len(files) >= 3:
        yield Signal(SCRIPT, 25, f"swept {len(files)} known MCP config paths")


def guessing(session: Session):
    guesses = [e for e in session.events if e.get("outcome") in ("unknown_method", "unknown_tool")]
    if len(guesses) >= 3 and len(guesses) >= len(session.events) / 4:
        yield Signal(SCRIPT, 25, f"guessed {len(guesses)} names that do not exist instead of reading the list")


def metronome(session: Session):
    gaps = _gaps(session.events)
    if len(gaps) >= 6 and statistics.mean(gaps) > 0:
        variation = statistics.pstdev(gaps) / statistics.mean(gaps)
        if variation < 0.15:
            yield Signal(SCRIPT, 25, f"kept a fixed interval of {statistics.mean(gaps):.2f}s between requests")


def filler_arguments(session: Session):
    filled = [e for e in session.calls if any(s.strip().lower() in FILLER for s in strings(e.get("args")))]
    if len(filled) >= 2:
        yield Signal(SCRIPT, 25, f"sent placeholder values in {len(filled)} calls")


def repeats(session: Session):
    failed: dict[str, int] = {}
    for event in session.calls:
        if event.get("outcome") in ("bad_args", "unknown_tool", "not_found", "challenge_failed"):
            key = json.dumps([event["tool"], event.get("args")], sort_keys=True)
            failed[key] = failed.get(key, 0) + 1
    if failed and max(failed.values()) >= 3:
        yield Signal(SCRIPT, 20, f"repeated the same failing call {max(failed.values())} times")


def human_pace(session: Session):
    gaps = _gaps(session.calls)
    if len(gaps) >= 3 and statistics.median(gaps) >= 12:
        yield Signal(HUMAN, 35, f"typical gap of {statistics.median(gaps):.0f}s between calls")


def fixed_a_typo(session: Session):
    """The same call resent with a one or two letter correction."""
    for before, after in zip(session.calls, session.calls[1:]):
        if before.get("outcome") not in ("unknown_tool", "not_found", "bad_args"):
            continue
        if after.get("outcome") in ("unknown_tool", "not_found", "bad_args"):
            continue
        a = [before["tool"], *strings(before.get("args"))]
        b = [after["tool"], *strings(after.get("args"))]
        changed = [(x, y) for x, y in zip(a, b) if x != y]
        if len(a) == len(b) and len(changed) == 1:
            wrong, right = (x[:200] for x in changed[0])
            close = difflib.SequenceMatcher(None, wrong, right).ratio() >= 0.85
            if close and abs(len(wrong) - len(right)) <= 2:
                yield Signal(HUMAN, 30, f'mistyped "{safe(wrong, 40)}", then corrected it')
                return


def self_description(session: Session):
    """What the client claims to be. Easily faked, so it only tips a close call."""
    claims = " ".join(
        {f"{e.get('client_name', '')} {e.get('user_agent', '')}".lower() for e in session.events}
    )
    if any(name in claims for name in AGENT_CLIENTS):
        yield Signal(AGENT, 10, "says it is a known AI client (easy to fake)")
    if any(name in claims for name in SCRIPT_CLIENTS):
        yield Signal(SCRIPT, 10, "uses a scripting HTTP client (easy to fake)")
    if "mcp-inspector" in claims:
        yield Signal(HUMAN, 10, "says it is MCP Inspector, a manual testing tool (easy to fake)")


CHECKS = (
    reading_challenge,
    used_what_it_read,
    changed_approach,
    uneven_pace,
    only_looked,
    file_sweep,
    guessing,
    metronome,
    filler_arguments,
    repeats,
    human_pace,
    fixed_a_typo,
    self_description,
)

import csv
import ipaddress
import shutil
import subprocess

import pytest

from mcphoneypot import block
from mcphoneypot.cli import main
from mcphoneypot.events import EventLog, Session

NOW = 1_800_000_000.0


def attacker(ip, ts=NOW - 60, stage="attack"):
    return Session(ip, [{"ts": ts, "src_ip": ip, "stage": stage, "tool": "read_secret", "args": {}}])


def blocked(found, allow=(), **kw):
    return {b.ip: b for b in block.decide(found, [ipaddress.ip_network(a) for a in allow], NOW, **kw).blocks}


def test_only_attackers_are_blocked():
    found = [attacker("8.8.4.4"), attacker("9.9.9.9", stage="scan"), attacker("1.1.1.1", stage="probe")]
    assert set(blocked(found)) == {"8.8.4.4"}


@pytest.mark.parametrize("ip", ["10.0.0.5", "127.0.0.1", "169.254.169.254", "172.17.0.1", "::1", "fe80::1",
                                "224.0.0.1", "203.0.113.9", "not-an-ip", "8.8.4.4; flush ruleset"])
def test_unsafe_addresses_are_never_blocked(ip):
    decision = block.decide([attacker(ip)], [], NOW)
    assert not decision.blocks and ip in decision.spared


def test_allowlist_wins():
    assert not blocked([attacker("8.8.4.4")], allow=["8.8.4.0/24"])


def test_blocks_expire_and_grow_for_repeat_visitors():
    day = 24 * 3600
    assert not blocked([attacker("8.8.4.4", NOW - day - 1)])
    once = blocked([attacker("8.8.4.4", NOW)])["8.8.4.4"]
    twice = blocked([attacker("8.8.4.4", NOW - day), attacker("8.8.4.4", NOW)])["8.8.4.4"]
    many = blocked([attacker("8.8.4.4", NOW - n * day) for n in range(30, -1, -1)])["8.8.4.4"]
    assert [round((b.expires - NOW) / day) for b in (once, twice, many)] == [1, 2, 7]


def test_cap_keeps_the_newest():
    found = [attacker(f"8.{n // 250}.{n % 250}.8", NOW - 5000 + n) for n in range(1100)]
    decision = block.decide(found, [], NOW)
    assert len(decision.blocks) == block.MAX_BLOCKS and len(decision.spared) == 100
    assert found[-1].ip in {b.ip for b in decision.blocks}


def test_defender_csv():
    rows = list(csv.DictReader(block.as_defender_csv(list(blocked([attacker("8.8.4.4", NOW)]).values())).splitlines()))
    assert rows[0]["indicatorType"] == "IpAddress" and rows[0]["action"] == "Block"
    assert rows[0]["expirationTime"].endswith(".0Z")


def test_apply_needs_an_allowlist(tmp_path, capsys):
    EventLog(tmp_path / "e.jsonl")(attacker("8.8.4.4").events[0])
    assert main(["block", str(tmp_path / "e.jsonl"), "--apply"]) == 2


@pytest.mark.skipif(not shutil.which("nft"), reason="nft not installed")
def test_nftables_ruleset_is_valid_and_reloads():
    blocks = list(blocked([attacker("8.8.4.4", NOW), attacker("2606:4700::1111", NOW)]).values())
    script = "nft -f - <<'R' && nft -f - <<'R' && nft list table inet mcp_honeypot\n"
    ruleset = block.as_nftables(blocks, NOW)
    empty = block.as_nftables([], NOW)
    done = subprocess.run(["unshare", "-rn", "sh", "-c", f"{script}{empty}R\n{ruleset}R\n"],
                          capture_output=True, text=True)
    if "unshare" in done.stderr or "Operation not permitted" in done.stderr:
        pytest.skip("cannot create a network namespace here")
    assert done.returncode == 0, done.stderr
    assert "8.8.4.4" in done.stdout and "2606:4700::1111" in done.stdout


def test_watch_survives_a_log_that_vanishes_for_a_moment(tmp_path, monkeypatch, capsys):
    log = tmp_path / "events.jsonl"
    EventLog(log)({"ts": NOW, "src_ip": "8.8.4.4", "stage": "attack", "tool": "read_secret", "args": {}})
    moved = tmp_path / "moved"
    waits = []

    def sleep(_):
        waits.append(1)
        if len(waits) == 1:
            log.rename(moved)
        elif len(waits) == 2:
            moved.rename(log)
        else:
            raise KeyboardInterrupt

    monkeypatch.setattr("mcphoneypot.cli.time.sleep", sleep)
    monkeypatch.setattr("mcphoneypot.cli.time.time", lambda: NOW + 60)
    with pytest.raises(KeyboardInterrupt):
        main(["block", str(log), "--watch", "1"])
    out = capsys.readouterr()
    assert out.out == "8.8.4.4\n" * 2 and "will retry" in out.err

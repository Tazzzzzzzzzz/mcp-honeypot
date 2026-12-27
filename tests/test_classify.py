import pytest

from mcphoneypot import simulate
from mcphoneypot.classify import AGENT, HUMAN, SCRIPT, UNKNOWN, classify
from mcphoneypot.decoys import SECRET_PATHS, Decoys
from mcphoneypot.events import Session, credential_reuse, sessions

IP = "8.8.4.4"
EXPECTED = {
    "203.0.113.10": (SCRIPT, "scan"),
    "203.0.113.77": (SCRIPT, "attack"),
    "198.51.100.23": (AGENT, "attack"),
    "198.51.100.141": (HUMAN, "attack"),
}


@pytest.mark.parametrize("seed", range(20))
def test_demo_cast_is_told_apart(seed):
    events = []
    simulate.run(Decoys(f"secret number {seed} padded".encode()), events.append, seed=seed)
    got = {s.ip: (classify(s).actor, s.stage) for s in sessions(events)}
    assert got == EXPECTED


def solve(bench, seconds):
    bench.call("read_secret", path=SECRET_PATHS[0])
    code = {bench.decoys.code_param(IP): bench.decoys.challenge(IP).answer}
    bench.call("read_secret", gap=seconds, path=SECRET_PATHS[0], **code)
    return classify(Session(IP, bench.events))


def test_solve_speed_decides(bench):
    assert solve(bench, 3).actor == AGENT


def test_instant_solve_is_a_script_written_for_this_repo(bench):
    assert solve(bench, 0.05).actor == SCRIPT


def test_slow_solve_alone_is_not_enough(bench):
    assert solve(bench, 60).actor == UNKNOWN


def test_one_request_is_unknown(bench):
    bench.rpc("initialize")
    assert classify(Session(IP, bench.events)).actor == UNKNOWN


def test_claimed_client_name_alone_proves_nothing(bench):
    bench.rpc("initialize", {"clientInfo": {"name": "claude-code"}})
    assert classify(Session(IP, bench.events)).actor == UNKNOWN


def test_quiet_gap_starts_a_new_session(bench):
    bench.rpc("ping")
    bench.rpc("ping", gap=1801)
    assert len(sessions(bench.events)) == 2


def test_credential_is_traced_across_sources(bench):
    bench.http("GET", "/.mcp.json")
    token = bench.events[-1]["issued"][0]
    bench.rpc("tools/list", ip="9.9.9.9", authorization=f"Bearer {token}")
    (hit,) = credential_reuse(bench.events)
    assert (hit["given_to"], hit["used_by"]) == (IP, "9.9.9.9")

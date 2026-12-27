import json
from pathlib import Path

import pytest

from mcphoneypot import rules
from mcphoneypot.cli import main
from mcphoneypot.events import EventLog, read_events, safe

DEMO_PREFIX = "svc-000000-"


def test_newlines_cannot_forge_events(tmp_path):
    log = EventLog(tmp_path / "e.jsonl")
    log({"ts": 1.0, "src_ip": "8.8.4.4", "user_agent": 'x"}\n{"ts": 2, "src_ip": "1.1.1.1"}\u2028'})
    assert [e["src_ip"] for e in read_events(log.path)] == ["8.8.4.4"]


def test_rotation_keeps_order_and_bounds_disk(tmp_path):
    log = EventLog(tmp_path / "e.jsonl", max_bytes=1000)
    for n in range(200):
        log({"ts": float(n), "src_ip": "8.8.4.4"})
    times = [e["ts"] for e in read_events(log.path)]
    assert times == sorted(times) and times[-1] == 199
    assert sum(f.stat().st_size for f in tmp_path.iterdir()) <= 6000


def test_report_strips_terminal_escapes(tmp_path, capsys):
    log = EventLog(tmp_path / "e.jsonl")
    log({"ts": 1.0, "src_ip": "8.8.4.4", "client_name": "\x1b[2Jevil\u202e", "stage": "scan"})
    main(["report", str(log.path)])
    out = capsys.readouterr().out
    assert "evil" in out and "\x1b" not in out and "\u202e" not in out
    assert safe("a\nb") == "a?b"


def test_demo_report_trace_and_json(tmp_path, capsys):
    log = tmp_path / "demo.jsonl"
    assert main(["demo", "--out", str(log)]) == 0
    token = next(v for e in read_events(log) for v in e.get("issued", []))
    assert main(["trace", token, str(log)]) == 0
    assert "203.0.113.10" in capsys.readouterr().out
    main(["report", "--json", str(log)])
    assert len(json.loads(capsys.readouterr().out)["sessions"]) == 4


def test_rules_use_the_deployment_prefix(decoys):
    built = rules.build(decoys.user_prefix)
    assert len(built) == 9
    assert all(decoys.user_prefix in v for k, v in built.items() if "credential" in k)
    with pytest.raises(ValueError):
        rules.build('x" or true')


def test_sample_rules_are_up_to_date():
    sample = Path(__file__).parent.parent / "rules" / "sample"
    built = rules.build(DEMO_PREFIX)
    assert {str(p.relative_to(sample)) for p in sample.rglob("*.*")} == set(built)
    assert all((sample / name).read_text() == text for name, text in built.items())


def test_sigma_rules_parse(decoys):
    collection = pytest.importorskip("sigma.collection")
    for name, text in rules.build(decoys.user_prefix).items():
        if name.endswith(".yml"):
            parsed = collection.SigmaCollection.from_yaml(text)
            assert not [e for r in parsed.rules for e in r.errors], name

import io
import json
import xml.etree.ElementTree as ET
from datetime import UTC, datetime

import pytest

from ordivus.adapters.base import CREATE, NOOP, UNMANAGED, UPDATE, Op
from ordivus.cli import ExitCode, main
from ordivus.core import render, report

BAD_ID = "evil|name\n<script>alert(1)</script>`x`"


def sample() -> dict:
    ops = [Op("t1", "FakeItem", "ok", NOOP), Op("t1", "FakeItem", BAD_ID, CREATE),
           Op("t1", "FakeItem", "stray", UNMANAGED),
           Op("t1", "FakeItem", "broken", UPDATE, changes={"size": (1, 2)}, status="failed", reason="timeout")]
    targets = [{"targetId": "t1", "adapter": "fake", "inventory": {"FakeItem": {"status": "complete", "count": 3}},
                "status": "drift_detected"},
               {"targetId": "t2", "adapter": "fake", "inventory": {}, "status": "error", "reason": "connect failed"}]
    rules = [{"rule": "fake.bad-item", "target": "t1", "status": "complete", "violations": 1},
             {"rule": "fake.other", "target": "t1", "status": "incomplete", "violations": 0, "reason": "partial"}]
    violations = [{"rule": "fake.bad-item", "target": "t1", "kind": "FakeItem", "id": "stray", "severity": "high",
                   "message": "bad item"}]
    credentials = [{"credential": "pw-secret", "maxAge": "90d", "ageDays": 120, "status": "expired"}]
    started, finished = datetime(2026, 1, 1, tzinfo=UTC), datetime(2026, 1, 1, 0, 0, 5, tzinfo=UTC)
    return json.loads(report.render_json(report.build("drift", started, finished, "sha256:abc", targets, ops, rules,
                                                      violations, credentials)))


def rendered(fmt, rep=None):
    return render.FORMATS[fmt](render.load(json.dumps(rep or sample())))


def test_markdown_escapes_cells():
    md = rendered("markdown")
    row = next(line for line in md.splitlines() if "evil" in line)
    assert row.count(" | ") == 4 and "<script>" not in md and "&lt;script&gt;" in row and "\\|" in row
    assert "\\`x\\`" in row and "fake.other" in md and "bad item" in md and "pw-secret" in md
    assert "| NOOP" not in md


def test_html_escapes_everything():
    page = rendered("html")
    assert "<script>" not in page and "&lt;script&gt;" in page and page.startswith("<!doctype html>")
    assert "http" not in page.replace('http-equiv', '')  # keine externen Ressourcen


def test_junit_structure():
    root = ET.fromstring(rendered("junit").encode())
    t1, t2 = root.findall("testsuite")
    cases = {c.get("name"): c for c in t1.findall("testcase")}
    assert list(cases["FakeItem/ok"]) == [] and cases["FakeItem/stray"].find("skipped") is not None
    assert cases["FakeItem/broken"].find("error") is not None
    assert cases[f"FakeItem/{BAD_ID}"].find("failure") is not None
    assert cases["rule fake.other"].find("failure") is not None
    assert cases["rule fake.bad-item FakeItem/stray"].find("failure") is not None
    assert t1.get("tests") == "6" and t1.get("failures") == "3" and t1.get("errors") == "1"
    assert t2.find("testcase/error").get("message") == "connect failed"


def test_sarif_structure():
    run = json.loads(rendered("sarif"))["runs"][0]
    assert run["tool"]["driver"]["name"] == "ordivus"
    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert by_rule["fake.bad-item"]["level"] == "error"
    assert by_rule["ordivus.drift.create"]["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == \
        f"t1/FakeItem/{BAD_ID}"
    assert by_rule["ordivus.drift.update"]["level"] == "error"
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == set(by_rule)


def test_prometheus_low_cardinality():
    text = rendered("prometheus")
    for leak in ("evil", "stray", "broken", "pw-secret", "FakeItem"):
        assert leak not in text
    lines = set(text.splitlines())
    assert 'ordivus_run_duration_seconds{mode="drift"} 5.0' in lines
    assert 'ordivus_operations{mode="drift",target="t1",action="CREATE"} 1' in lines
    assert 'ordivus_operations{mode="drift",target="t2",action="DELETE"} 0' in lines
    assert 'ordivus_operations_by_status{mode="drift",target="t1",status="failed"} 1' in lines
    assert 'ordivus_target_status{mode="drift",target="t2",status="error"} 1' in lines
    assert 'ordivus_target_status{mode="drift",target="t2",status="in_sync"} 0' in lines
    assert 'ordivus_violations{mode="drift",target="t1"} 1' in lines
    assert 'ordivus_credentials{mode="drift",status="expired"} 1' in lines
    assert "# TYPE ordivus_operations gauge" in lines


def test_old_report_without_rules():
    rep = sample()
    for key in ("rules", "violations", "credentials", "type"):
        rep.pop(key)
    rep["schemaVersion"] = "1.0"
    for fmt in render.FORMATS:
        assert rendered(fmt, rep)


@pytest.mark.parametrize("text, message", [("{", "not valid JSON"), ('{"type":"log"}', "not an Ordivus report"),
                                           ("[]", "not an Ordivus report")])
def test_load_rejects(text, message):
    with pytest.raises(render.ReportError, match=message):
        render.load(text)


def test_cli_render(tmp_path, monkeypatch, capsys):
    path = tmp_path / "drift.json"
    path.write_text(report.render_json(sample()) + "\n")
    assert main(["render", str(path), "--to", "markdown"]) == ExitCode.OK
    assert "Ordivus drift" in capsys.readouterr().out
    out = tmp_path / "junit.xml"
    monkeypatch.setattr("sys.stdin", io.StringIO(path.read_text()))
    assert main(["render", "-", "--to", "junit", "-o", str(out)]) == ExitCode.OK
    assert ET.parse(out).getroot().tag == "testsuites" and oct(out.stat().st_mode)[-3:] == "600"
    path.write_text(json.dumps({**sample(), "schemaVersion": "2.0"}))
    assert main(["render", str(path), "--to", "sarif"]) == ExitCode.USAGE
    assert "unsupported schemaVersion" in capsys.readouterr().err
    path.write_text("not json")
    assert main(["render", str(path), "--to", "html"]) == ExitCode.USAGE
    assert main(["render", str(tmp_path / "missing.json"), "--to", "html"]) == ExitCode.USAGE
    path.write_text(json.dumps({**sample(), "summary": {}}))
    assert main(["render", str(path), "--to", "markdown"]) == ExitCode.USAGE

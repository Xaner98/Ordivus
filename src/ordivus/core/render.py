"""Konverter für einen fertigen JSON-Report (Markdown, HTML, JUnit, SARIF, Prometheus); liest nur den Report."""

import html
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime

from ordivus.adapters.base import BLOCKED, IGNORE, NOOP, UNKNOWN, UNMANAGED
from ordivus.core.report import ACTIONABLE, ACTIONS

TARGET_STATUSES = ("in_sync", "drift_detected", "incomplete", "applied", "partial", "error", "skipped")
OP_STATUSES = ("failed", "unverified", "conflict", "skipped", "denied")
CREDENTIAL_STATUSES = ("ok", "expired", "unknown", "absent", "conflict")


class ReportError(ValueError):
    pass


def load(text: str) -> dict:
    """JSON-Report (mit oder ohne ``"type":"report"``) prüfen; ältere 1.x ohne rules/violations/credentials."""
    try:
        data = json.loads(text)
    except ValueError:
        raise ReportError("not valid JSON") from None
    if (not isinstance(data, dict) or data.get("type", "report") != "report" or not isinstance(data.get("run"), dict)
            or not isinstance(data.get("targets"), list) or not isinstance(data.get("operations"), list)):
        raise ReportError("not an Ordivus report")
    if str(data.get("schemaVersion", "")).split(".")[0] != "1":
        raise ReportError(f"unsupported schemaVersion {data.get('schemaVersion')!r} (supported: 1.x)")
    data.pop("type", None)
    for key in ("rules", "violations", "credentials"):
        data.setdefault(key, [])
    return data


def _changes(o: dict) -> str:
    return "; ".join(f"{f}: {json.dumps(c['old'], default=str)} -> {json.dumps(c['new'], default=str)}"
                     for f, c in o.get("changes", {}).items())


def _blocks(rep: dict):
    """Gemeinsamer Inhalt für Markdown und HTML: ("title"|"h"|"p", text) oder ("table", header, rows)."""
    run, s = rep["run"], rep["summary"]
    yield "title", f"Ordivus {run['mode']}"
    yield "p", f"config {run['configDigest']} · engine {run['engineVersion']} · finished {run['finishedAt']}"
    counts = ", ".join(f"{a} {n}" for a, n in s["actions"].items() if n) or "nothing"
    yield "p", (f"Summary: {counts}; actionable {s['actionableDrift']}, failed {s['failed']}, unverified "
                f"{s['unverified']}, target errors {s['targetErrors']}, violations {s.get('violations', 0)}")
    for t in rep["targets"]:
        tid = t["targetId"]
        server = f" ({t['serverVersion']})" if t.get("serverVersion") else ""
        yield "h", f"Target {tid} [{t['adapter']}]{server}: {t['status']}" + (f" - {t['reason']}" if t.get("reason")
                                                                                 else "")
        if t.get("inventory"):
            yield "p", "Inventory: " + ", ".join(f"{k} {i['status']} ({i['count']})" for k, i in t["inventory"].items())
        rows = [(o["action"], f"{o['kind']}/{o['id']}", o["status"] or "", o.get("reason", ""), _changes(o))
                for o in rep["operations"] if o["target"] == tid and o["action"] != NOOP]
        if rows:
            yield "table", ("Action", "Resource", "Status", "Reason", "Changes"), rows
        rows = [(r["rule"], r.get("reason", "")) for r in rep["rules"]
                if r["target"] == tid and r["status"] != "complete"]
        if rows:
            yield "table", ("Rule not fully evaluated", "Reason"), rows
        rows = [(v["severity"], v["rule"], f"{v['kind']}/{v['id']}", v["message"])
                for v in rep["violations"] if v["target"] == tid]
        if rows:
            yield "table", ("Severity", "Rule", "Resource", "Message"), rows
    if rep["credentials"]:
        yield "h", "Credentials"
        yield "table", ("Credential", "Age (days)", "maxAge", "Status"), [
            (c["credential"], "unknown" if c["ageDays"] is None else c["ageDays"], c["maxAge"], c["status"])
            for c in rep["credentials"]]


def _md(value) -> str:
    # Objektnamen aus Zielsystemen dürfen weder die Tabelle sprengen noch Markup/HTML einschleusen
    text = re.sub(r"[\r\n]+", " ", html.escape(str(value), quote=False))
    return re.sub(r"([\\`*_\[\]|~#])", r"\\\1", text)


def markdown(rep: dict) -> str:
    out = []
    for kind, *args in _blocks(rep):
        if kind == "table":
            head, rows = args
            out.append("\n".join(["| " + " | ".join(map(_md, head)) + " |", "|" + " --- |" * len(head)]
                                 + ["| " + " | ".join(map(_md, r)) + " |" for r in rows]))
        else:
            out.append({"title": "## ", "h": "### ", "p": ""}[kind] + _md(args[0]))
    return "\n\n".join(out)


def html_page(rep: dict) -> str:
    e, out = html.escape, []
    for kind, *args in _blocks(rep):
        if kind == "table":
            head, rows = args
            out.append("<table><tr>" + "".join(f"<th>{e(str(h))}</th>" for h in head) + "</tr>"
                       + "".join("<tr>" + "".join(f"<td>{e(str(c))}</td>" for c in r) + "</tr>" for r in rows)
                       + "</table>")
        else:
            tag = {"title": "h1", "h": "h2", "p": "p"}[kind]
            out.append(f"<{tag}>{e(args[0])}</{tag}>")
    title = e(f"Ordivus {rep['run']['mode']} report")
    return ("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">"
            f"<title>{title}</title><style>body{{font-family:sans-serif;margin:1em}}table{{border-collapse:collapse}}"
            "td,th{border:1px solid #999;padding:.2em .5em;text-align:left;vertical-align:top}</style></head><body>\n"
            + "\n".join(out) + "\n</body></html>")


def junit(rep: dict) -> str:
    root = ET.Element("testsuites", name=f"ordivus {rep['run']['mode']}")
    for t in rep["targets"]:
        tid = t["targetId"]
        cases = []  # (name, result, message); result None = bestanden
        if t["status"] in ("error", "skipped"):
            cases.append(("target", "error" if t["status"] == "error" else "skipped", t.get("reason", t["status"])))
        for o in rep["operations"]:
            if o["target"] != tid:
                continue
            name, reason = f"{o['kind']}/{o['id']}", o.get("reason", "")
            if o["status"] == "failed":
                cases.append((name, "error", f"{o['action']} failed" + (f": {reason}" if reason else "")))
            elif o["action"] in (UNMANAGED, IGNORE):
                cases.append((name, "skipped", o["action"]))
            elif o["action"] == NOOP or o["status"] == "succeeded":
                cases.append((name, None, ""))
            else:
                status = f" [{o['status']}]" if o["status"] else ""
                cases.append((name, "failure", f"{o['action']}{status}" + (f": {reason}" if reason else "")))
        for r in rep["rules"]:
            if r["target"] == tid and r["status"] != "complete":
                cases.append((f"rule {r['rule']}", "failure", f"not fully evaluated: {r.get('reason', '')}"))
        for v in rep["violations"]:
            if v["target"] == tid:
                cases.append((f"rule {v['rule']} {v['kind']}/{v['id']}", "failure",
                             f"[{v['severity']}] {v['message']}"))
        counts = Counter(result for _, result, _ in cases)
        suite = ET.SubElement(root, "testsuite", name=tid, tests=str(len(cases)), failures=str(counts["failure"]),
                              errors=str(counts["error"]), skipped=str(counts["skipped"]))
        for name, result, message in cases:
            tc = ET.SubElement(suite, "testcase", classname=tid, name=name)
            if result:
                ET.SubElement(tc, result, message=message).text = message
    text = ET.tostring(root, encoding="unicode", xml_declaration=True)
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)  # in XML 1.0 unzulässig, auch escaped


def sarif(rep: dict) -> str:
    rules, results = {}, []

    def result(rule_id, description, level, message, target, kind, rid):
        rules.setdefault(rule_id, {"id": rule_id, "shortDescription": {"text": description}})
        results.append({"ruleId": rule_id, "level": level, "message": {"text": message}, "locations": [
            {"logicalLocations": [{"fullyQualifiedName": f"{target}/{kind}/{rid}", "kind": "resource"}]}]})

    for v in rep["violations"]:
        level = {"critical": "error", "high": "error", "medium": "warning"}.get(v["severity"], "note")
        result(v["rule"], v["rule"], level, v["message"], v["target"], v["kind"], v["id"])
    for o in rep["operations"]:
        if (o["action"] in ACTIONABLE or o["action"] in (BLOCKED, UNKNOWN)) and o["status"] != "succeeded":
            message = o["action"] + (f" [{o['status']}]" if o["status"] else "") + (
                f": {o['reason']}" if o.get("reason") else "")
            result(f"ordivus.drift.{o['action'].lower()}", f"Ordivus operation {o['action']}",
                   "error" if o["status"] == "failed" else "warning", message, o["target"], o["kind"], o["id"])
    driver = {"name": "ordivus", "version": rep["run"]["engineVersion"], "rules": list(rules.values())}
    return json.dumps({"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
                       "runs": [{"tool": {"driver": driver}, "results": results}]}, indent=2)


def _label(value) -> str:
    return str(value).replace("\\", r"\\").replace("\n", r"\n").replace('"', r"\"")


def prometheus(rep: dict) -> str:
    """Nur aggregierte Werte, Labels mode/target/action/status: nie Ressourcen-, Nutzer- oder Credential-Namen."""
    mode = rep["run"]["mode"]
    started, finished = (datetime.fromisoformat(rep["run"][k]) for k in ("startedAt", "finishedAt"))
    targets = [t["targetId"] for t in rep["targets"]]
    actions = Counter((o["target"], o["action"]) for o in rep["operations"])
    statuses = Counter((o["target"], o["status"]) for o in rep["operations"])
    violations = Counter(v["target"] for v in rep["violations"])
    credentials = Counter(c["status"] for c in rep["credentials"])
    metrics = [
        ("ordivus_run_timestamp_seconds", "Finish time of the run (Unix time).", [({}, finished.timestamp())]),
        ("ordivus_run_duration_seconds", "Duration of the run.", [({}, (finished - started).total_seconds())]),
        # IGNORE fehlt: der Report zählt Exclusions nur gesamt, nicht je Target
        ("ordivus_operations", "Operations by target and action.",
         [({"target": t, "action": a}, actions[t, a]) for t in targets for a in ACTIONS if a != IGNORE]),
        ("ordivus_operations_by_status", "Operations by target and execution status.",
         [({"target": t, "status": s}, statuses[t, s]) for t in targets for s in OP_STATUSES]),
        ("ordivus_target_status", "Target status (1 for the current status).",
         [({"target": t["targetId"], "status": s}, int(t["status"] == s)) for t in rep["targets"]
          for s in dict.fromkeys(TARGET_STATUSES + (t["status"],))]),
        ("ordivus_violations", "Rule violations by target.", [({"target": t}, violations[t]) for t in targets]),
        ("ordivus_credentials", "Credentials with maxAge by age status.",
         [({"status": s}, credentials[s]) for s in dict.fromkeys(CREDENTIAL_STATUSES + tuple(credentials))]),
    ]
    lines = []
    for name, help_text, samples in metrics:
        lines += [f"# HELP {name} {help_text}", f"# TYPE {name} gauge"]
        for labels, value in samples:
            labels = ",".join(f'{k}="{_label(v)}"' for k, v in {"mode": mode, **labels}.items())
            lines.append(f"{name}{{{labels}}} {value}")
    return "\n".join(lines)


FORMATS = {"markdown": markdown, "html": html_page, "junit": junit, "sarif": sarif, "prometheus": prometheus}

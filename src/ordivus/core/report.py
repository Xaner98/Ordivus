"""Report-Modell (§15.1), Exit-Code-Ableitung und Renderer (JSON Lines, Human) desselben Modells."""

import json
from collections import Counter
from importlib.metadata import version

from ordivus.adapters.base import (
    BLOCKED,
    CREATE,
    CREATE_SECRET,
    DELETE,
    IGNORE,
    NOOP,
    ROTATE_SECRET,
    SET_PASSWORD,
    UNDESIRABLE,
    UNKNOWN,
    UNMANAGED,
    UPDATE,
    Op,
)

SCHEMA_VERSION = "1.2"  # 1.1: rules, violations, summary.violations; 1.2: ROTATE_SECRET, credentials
ACTIONS = (NOOP, CREATE_SECRET, ROTATE_SECRET, CREATE, UPDATE, SET_PASSWORD, DELETE, UNMANAGED, UNDESIRABLE, IGNORE,
           UNKNOWN, BLOCKED)
ACTIONABLE = (CREATE_SECRET, ROTATE_SECRET, CREATE, UPDATE, SET_PASSWORD, DELETE)
REDACTED = "<redacted>"


def _op(op: Op) -> dict:
    changes = {f: {"old": old, "new": new} for f, (old, new) in op.changes.items()}
    if op.action == CREATE and op.desired:
        changes = {f: {"old": None, "new": v} for f, v in sorted(op.desired.attrs.items())}
    if op.action in (SET_PASSWORD, ROTATE_SECRET):  # Passwörter nur hier/CREATE_SECRET sichtbar, nie bei CREATE
        changes["password"] = {"old": REDACTED, "new": REDACTED}
    out = {"target": op.target, "kind": op.kind, "id": op.id, "action": op.action, "status": op.status,
           "changes": changes}
    if op.observed and not op.observed.manageable:
        out["manageable"] = False
    if op.observed and op.observed.system:
        out["system"] = True
    return {**out, "reason": op.reason} if op.reason else out


def target_status(mode: str, inventory: dict, ops: list[Op], authoritative: bool = False) -> str:
    incomplete = any(i["status"] != "complete" for i in inventory.values())
    if mode == "apply":
        if any(o.status in ("failed", "unverified", "skipped", "conflict") and o.action in ACTIONABLE for o in ops):
            return "partial"
        if any(o.action == UNKNOWN and o.desired is not None for o in ops):
            return "incomplete"  # deklarierte Ressource weder angelegt noch geprüft: nie "in_sync"
        if authoritative and incomplete:
            return "incomplete"  # nicht Deklariertes ist unbekannt: Authoritative-Zustand nicht belegt
        if any(o.action == BLOCKED for o in ops):
            return "drift_detected"  # wie plan: die blockierte Abweichung bleibt bestehen
        return "applied" if any(o.status == "succeeded" for o in ops) else "in_sync"
    if any(o.action in ACTIONABLE or o.action == BLOCKED for o in ops):
        return "drift_detected"
    if incomplete or any(o.action == UNKNOWN for o in ops):
        return "incomplete"
    return "in_sync"


def build(mode, started, finished, digest: str, targets: list[dict], ops: list[Op], rules: list[dict] = (),
          violations: list[dict] = (), credentials: list[dict] = ()) -> dict:
    counts = Counter(o.action for o in ops)
    statuses = Counter(o.status for o in ops)
    return {
        "schemaVersion": SCHEMA_VERSION,
        "run": {
            "mode": mode,
            "startedAt": started.isoformat().replace("+00:00", "Z"),
            "finishedAt": finished.isoformat().replace("+00:00", "Z"),
            "configDigest": digest,
            "engineVersion": version("ordivus"),
            "identity": {"value": None, "source": "unknown"},
        },
        "summary": {
            "actions": {a: counts[a] for a in ACTIONS},
            "actionableDrift": sum(counts[a] for a in ACTIONABLE),
            "failed": statuses["failed"],
            "unverified": statuses["unverified"],
            "targetErrors": sum(t["status"] == "error" for t in targets),
            "violations": len(violations),
        },
        "targets": targets,
        "operations": [_op(o) for o in ops if o.action != IGNORE],  # Exclusions nur gezählt (§5.2)
        "rules": list(rules),
        "violations": list(violations),
        "credentials": list(credentials),  # Alter je Credential mit maxAge, nie Werte
        "secretsIncluded": False,
    }


def exit_code(report: dict, fail_on: str | None = None) -> int:
    """14 Teilausführung > 13 Target/Credential/Sichtbarkeit > 11 Policy-Verweigerung > 10 Schwelle > 0."""
    ops, summary, apply = report["operations"], report["summary"], report["run"]["mode"] == "apply"
    statuses = {t["status"] for t in report["targets"]}
    if summary["failed"] or summary["unverified"] or (apply and "partial" in statuses):
        return 14
    if summary["targetErrors"] or (apply and ("incomplete" in statuses or any(
            o["kind"] == "Credential" and o["action"] == UNKNOWN for o in ops))):
        return 13
    # BLOCKED gibt es in apply nur an deklarierten Ressourcen (Authoritative-Verbot bricht vorher ab)
    if apply and any(o["status"] == "denied" or o["action"] == BLOCKED for o in ops):
        return 11
    actions = summary["actions"]
    # nicht vollständig ausgewertete Regel: Compliance nicht belegt, zählt wie ein Verstoß
    violated = summary["violations"] > 0 or any(r["status"] != "complete" for r in report["rules"])
    exceeded = {
        None: False,
        "changes": summary["actionableDrift"] > 0,
        "actionable": summary["actionableDrift"] > 0,
        "unmanaged": summary["actionableDrift"] + actions[UNMANAGED] + actions[UNDESIRABLE] > 0,
        "unknown": actions[UNKNOWN] > 0 or "incomplete" in statuses,
        "any": any(o["action"] != NOOP for o in ops) or "incomplete" in statuses or violated,
        "violations": violated,
    }[fail_on]
    return 10 if exceeded else 0


def render_json(report: dict) -> str:
    return json.dumps({"type": "report", **report}, default=str, separators=(",", ":"))


def _value(v) -> str:
    return json.dumps(v, default=str)


def render_human(report: dict) -> str:
    run = report["run"]
    lines = [f"ordivus {run['mode']}  config {run['configDigest']}  engine {run['engineVersion']}"]
    for t in report["targets"]:
        inventory = ", ".join(f"{k} {i['status']} ({i['count']})" for k, i in t["inventory"].items())
        server = f" ({t['serverVersion']})" if t.get("serverVersion") else ""
        lines.append(f"\ntarget {t['targetId']} [{t['adapter']}]{server}: {t['status']}"
                     + (f" - {t['reason']}" if t.get("reason") else ""))
        if inventory:
            lines.append(f"  inventory: {inventory}")
        for o in report["operations"]:
            if o["target"] != t["targetId"] or o["action"] == NOOP:
                continue
            status = f" [{o['status']}]" if o["status"] else ""
            lines.append(f"  {o['action']:<14} {o['kind']}/{o['id']}{status}"
                         + (f"  ({o['reason']})" if o.get("reason") else ""))
            lines += [f"      {f}: {_value(c['old'])} -> {_value(c['new'])}" for f, c in o["changes"].items()]
        for r in report["rules"]:
            if r["target"] == t["targetId"] and r["status"] != "complete":
                lines.append(f"  RULE {r['rule']} not fully evaluated: {r['reason']}")
        lines += [f"  VIOLATION [{v['severity']}] {v['rule']} {v['kind']}/{v['id']}: {v['message']}"
                  for v in report["violations"] if v["target"] == t["targetId"]]
    for c in report.get("credentials", []):
        age = "unknown" if c["ageDays"] is None else f"{c['ageDays']}d"
        lines.append(f"\ncredential {c['credential']}: age {age}, maxAge {c['maxAge']} ({c['status']})")
    s = report["summary"]
    counts = " ".join(f"{a}={n}" for a, n in s["actions"].items() if n)
    lines.append(f"\nsummary: {counts or 'nothing'}; actionable={s['actionableDrift']} "
                 f"failed={s['failed']} unverified={s['unverified']} targetErrors={s['targetErrors']}"
                 + (f" violations={s['violations']}" if report["rules"] else ""))
    return "\n".join(lines)

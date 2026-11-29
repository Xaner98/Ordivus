"""Passwortalter (maxAge) und Rotation über einen Provider mit Erstellzeit (wie OpenBao KV v2)."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from conftest import doc

from ordivus.adapters.base import Secret
from ordivus.cli import ExitCode, main
from ordivus.core import config, engine, report
from ordivus.core.config import ConfigError
from ordivus.core.policy import OperatorPolicy
from ordivus.credentials import PROVIDERS
from ordivus.credentials.base import ABSENT, PRESENT, UNKNOWN, CredentialProvider, State

NOW = datetime(2026, 11, 30, 12, 0, tzinfo=UTC)


class Aged(CredentialProvider):
    """In-Memory-KV mit Versionen und Erstellzeit; ``store``: path -> [value, version, created|None]."""

    type, reports_age = "aged", True
    store: dict = {}
    unknown = False

    def state(self, ref):
        if self.unknown:
            return State(UNKNOWN, "metadata read returned HTTP 403")
        if ref["path"] not in self.store:
            return ABSENT
        _, version, created = self.store[ref["path"]]
        return State(PRESENT, version=version, created=created)

    def read(self, ref):
        return Secret(self.store[ref["path"]][0])

    def create_if_absent(self, ref, value):
        self.store.setdefault(ref["path"], [value.reveal(), 1, NOW])
        return self.read(ref)

    def rotate(self, ref, value, version):
        if self.store[ref["path"]][1] != version:
            return False
        self.store[ref["path"]] = [value.reveal(), version + 1, NOW]
        return True


class Fixed(datetime):
    @classmethod
    def now(cls, tz=None):
        return NOW


@pytest.fixture(autouse=True)
def aged(monkeypatch):
    monkeypatch.setitem(PROVIDERS, "aged", Aged)
    monkeypatch.setattr(engine, "datetime", Fixed)
    Aged.store, Aged.unknown = {}, False
    return Aged


def setup(cfg, fake, age, *users, max_age="90d", password="old", targets=("t1",)):
    Aged.store["pw"] = [password, 3, NOW - age]
    docs = [doc("CredentialProvider", "kv", type="aged"),
            doc("Credential", "pw", providerRef="kv", path="pw", maxAge=max_age)]
    for t in targets:
        if t != "t1":
            docs.append(doc("Target", t, adapter="fake", instance=t))
        for u in users:
            name = u if t == "t1" else f"{t}-{u}"  # Dokumentnamen sind global eindeutig
            fake.put("i1" if t == "t1" else t, "FakeUser", name, password=password)
            docs.append(doc("FakeUser", name, targetRef=t, attrs={}, credentials={"credentialRef": "pw"}))
    return cfg(*docs)


def run(path, mode, **policy):
    return engine.run(mode, config.load(path), OperatorPolicy(**policy))


def actions(rep):
    return [(o["target"], o["kind"], o["id"], o["action"], o["status"]) for o in rep["operations"]
            if o["action"] != "NOOP"]


@pytest.mark.parametrize("value, seconds", [("90d", 90 * 86400), ("12h", 43200), ("30m", 1800), ("1s", 1),
                                            ("90", None), (90, None), ("0d", None), ("1.5d", None), ("2w", None),
                                            (" 9d", None), ("9D", None), ("", None), (None, None)])
def test_duration(value, seconds):
    assert engine.duration(value) == seconds


@pytest.mark.parametrize("seconds, text", [(0, "0s"), (59, "59s"), (60, "1m"), (3599, "59m"), (3600, "1h"),
                                           (86399, "23h"), (86400, "1d"), (120 * 86400 + 5, "120d")])
def test_human_age(seconds, text):
    assert engine._human(seconds) == text


@pytest.mark.parametrize("age, rotate", [(timedelta(days=90), False), (timedelta(days=90, seconds=1), True),
                                         (timedelta(0), False), (timedelta(seconds=-30), False)])
def test_age_boundary(cfg, fake, age, rotate):
    rep = run(setup(cfg, fake, age, "u1"), "plan")
    assert (("t1", "Credential", "pw", "ROTATE_SECRET", "planned") in actions(rep)) is rotate
    assert rep["credentials"] == [{"credential": "pw", "maxAge": "90d", "ageDays": max(0, age.days),
                                   "status": "expired" if rotate else "ok"}]


def test_config_errors(cfg, tmp_path):
    bad = [doc("Credential", "f", providerRef="files", path="f", maxAge="90d"),
           doc("CredentialProvider", "kv", type="aged"),
           doc("Credential", "fmt", providerRef="kv", path="x", maxAge=90),
           doc("Credential", "unused", providerRef="kv", path="y", maxAge="1d"),
           doc("Credential", "soc", providerRef="kv", path="z", maxAge="1d"),
           doc("FakeUser", "u1", targetRef="t1", credentials={"credentialRef": "f"}),
           doc("FakeUser", "u2", targetRef="t1", credentials={"credentialRef": "fmt"}),
           doc("FakeUser", "u3", targetRef="t1",
               credentials={"credentialRef": "soc", "passwordPolicy": "set-on-create"})]
    path = cfg(*bad)
    with pytest.raises(ConfigError) as e:
        engine.prepare(config.load(path))
    text = "\n".join(e.value.errors)
    assert "02.json:1: spec.maxAge needs a provider that reports the secret's creation time" in text
    assert "provider 'files' (file) does not" in text
    assert "04.json:1: spec.maxAge must be a duration" in text
    assert "05.json:1: spec.maxAge requires the credential to be used" in text
    assert "06.json:1: spec.maxAge cannot be combined with passwordPolicy 'set-on-create'" in text
    assert main(["plan", "-f", str(path)]) == ExitCode.CONFIG


def test_plan_reports_rotation_as_drift_without_writing(cfg, fake, capsys):
    path = setup(cfg, fake, timedelta(days=120), "u1", "u2")
    for mode in ("plan", "drift"):
        rep = run(path, mode)
        assert actions(rep) == [("t1", "Credential", "pw", "ROTATE_SECRET", "planned"),
                                ("t1", "FakeUser", "u1", "SET_PASSWORD", "planned"),
                                ("t1", "FakeUser", "u2", "SET_PASSWORD", "planned")]
        rot = rep["operations"][0]
        assert rot["reason"] == "age 120d exceeds maxAge 90d"
        assert rot["changes"] == {"password": {"old": "<redacted>", "new": "<redacted>"}}
        assert rep["targets"][0]["status"] == "drift_detected"
    assert Aged.store["pw"][:2] == ["old", 3] and fake.calls == []
    assert main(["drift", "-f", str(path), "--fail-on", "actionable"]) == ExitCode.DRIFT
    out = capsys.readouterr().out
    assert "credential pw: age 120d, maxAge 90d (expired)" in out and "old" not in out.replace("<redacted>", "")


def test_apply_rotates_once_then_converges(cfg, fake, capsys):
    path = setup(cfg, fake, timedelta(days=120), "u1", "u2", targets=("t1", "t2"))
    rep = run(path, "apply")
    assert report.exit_code(rep) == 0, rep["operations"]
    value, version, _ = Aged.store["pw"]
    assert version == 4 and value != "old" and len(value) == 32  # genau eine neue Version für zwei Targets
    assert {u["password"] for inst in fake.store.values() for u in inst["FakeUser"].values()} == {value}
    assert [a[3] for a in actions(rep) if a[0] == "t1"] == ["ROTATE_SECRET", "SET_PASSWORD", "SET_PASSWORD"]
    assert [a[3] for a in actions(rep) if a[0] == "t2"] == ["ROTATE_SECRET", "SET_PASSWORD", "SET_PASSWORD"]
    assert all(a[4] == "succeeded" for a in actions(rep))
    assert rep["operations"][next(i for i, a in enumerate(rep["operations"]) if a["target"] == "t2")]["reason"] \
        == "rotated earlier in this run"
    assert value not in json.dumps(rep) + report.render_human(rep)
    fake.calls.clear()
    rep = run(path, "plan")
    assert actions(rep) == [] and fake.calls == [] and rep["credentials"][0]["status"] == "ok"


def test_rotation_needs_password_reset_permission(cfg, fake):
    path = setup(cfg, fake, timedelta(days=120), "u1")
    rep = run(path, "apply", allowPasswordReset=False)
    assert actions(rep) == [("t1", "Credential", "pw", "BLOCKED", "denied"),
                            ("t1", "FakeUser", "u1", "BLOCKED", "denied")]
    assert "not permitted by operator policy" in rep["operations"][0]["reason"]
    assert Aged.store["pw"][:2] == ["old", 3] and fake.calls == []
    assert report.exit_code(rep) == ExitCode.POLICY


def test_unknown_age_is_never_fresh(cfg, fake):
    path = setup(cfg, fake, timedelta(0), "u1")
    Aged.store["pw"][2] = None  # keine Erstellzeit
    rep = run(path, "drift")
    assert actions(rep) == [("t1", "Credential", "pw", "UNKNOWN", None)]
    assert "age unknown" in rep["operations"][0]["reason"] and rep["targets"][0]["status"] == "incomplete"
    assert rep["credentials"][0]["ageDays"] is None and rep["credentials"][0]["status"] == "unknown"
    assert main(["drift", "-f", str(path), "--fail-on", "unknown"]) == ExitCode.DRIFT
    Aged.unknown = True  # Metadaten nicht lesbar (403)
    rep = run(path, "apply")
    assert ("t1", "Credential", "pw", "UNKNOWN", None) in actions(rep) and fake.calls == []
    assert rep["credentials"][0]["status"] == "unknown" and report.exit_code(rep) == ExitCode.TARGET


def test_lost_cas_sets_nothing_on_targets(cfg, fake, monkeypatch):
    path = setup(cfg, fake, timedelta(days=120), "u1")
    original = Aged.rotate

    def race(self, ref, value, version):  # konkurrierender Lauf rotiert zwischen Plan und Schreiben
        Aged.store["pw"] = ["theirs", version + 1, NOW]
        return original(self, ref, value, version)

    monkeypatch.setattr(Aged, "rotate", race)
    rep = run(path, "apply")
    assert actions(rep) == [("t1", "Credential", "pw", "ROTATE_SECRET", "conflict"),
                            ("t1", "FakeUser", "u1", "SET_PASSWORD", "conflict")]
    assert "check-and-set" in rep["operations"][0]["reason"]
    assert Aged.store["pw"][0] == "theirs" and fake.calls == [] and report.exit_code(rep) == ExitCode.PARTIAL
    assert fake.store["i1"]["FakeUser"]["u1"]["password"] == "old"


def test_target_failure_after_rotation_heals_next_run(cfg, fake):
    path = setup(cfg, fake, timedelta(days=120), "u1", "u2")
    fake.fail[("i1", "SET_PASSWORD", "u1")] = "boom"
    rep = run(path, "apply")
    assert [a[4] for a in actions(rep)] == ["succeeded", "failed", "skipped"]
    assert report.exit_code(rep) == ExitCode.PARTIAL
    value = Aged.store["pw"][0]
    assert value != "old" and fake.store["i1"]["FakeUser"]["u1"]["password"] == "old"  # Secret schon neu
    fake.fail.clear()
    rep = run(path, "plan")  # Secret frisch: keine zweite Rotation, verify findet beide Abweichungen
    assert actions(rep) == [("t1", "FakeUser", "u1", "SET_PASSWORD", "planned"),
                            ("t1", "FakeUser", "u2", "SET_PASSWORD", "planned")]
    rep = run(path, "apply")
    assert report.exit_code(rep) == 0 and Aged.store["pw"][0] == value
    assert {u["password"] for u in fake.store["i1"]["FakeUser"].values()} == {value}


def blocked_rotation(rep):
    rot = next(o for o in rep["operations"] if o["kind"] == "Credential")
    assert (rot["action"], rot["status"]) == ("BLOCKED", "skipped"), rot
    assert not any(o["action"] in ("ROTATE_SECRET", "SET_PASSWORD") for o in rep["operations"])
    return rot["reason"]


def test_consumer_that_cannot_receive_blocks_rotation(cfg, fake):
    path = setup(cfg, fake, timedelta(days=120), "u1", "u2")
    fake.store["i1"]["FakeUser"]["u2"]["manageable"] = False  # deklariert, aber nicht änderbar → BLOCKED
    assert "FakeUser/u2 on target 't1'" in blocked_rotation(run(path, "plan"))
    rep = run(path, "apply")
    assert "not every user can receive the new password" in blocked_rotation(rep)
    assert Aged.store["pw"][:2] == ["old", 3] and fake.calls == [] and report.exit_code(rep) == ExitCode.POLICY


def test_unreachable_or_partial_or_unselected_target_blocks_rotation(cfg, fake):
    path = setup(cfg, fake, timedelta(days=120), "u1", targets=("t1", "t2"))
    fake.connect_error.add("t2")  # t2 erst nach t1 an der Reihe: t1 darf trotzdem nicht rotieren
    rep = run(path, "apply")
    assert "t2-u1 on target 't2'" in blocked_rotation(rep) and report.exit_code(rep) == ExitCode.TARGET
    fake.connect_error.clear()
    fake.discovery_status[("t2", "FakeUser")] = "partial"
    assert "discovery partial" in blocked_rotation(run(path, "apply"))
    fake.discovery_status.clear()
    rep = engine.run("apply", config.load(path), OperatorPolicy(), only=["t1"])
    assert "target not in this run" in blocked_rotation(rep)
    assert Aged.store["pw"][:2] == ["old", 3] and fake.calls == []


def test_failed_rotation_is_not_retried_by_later_target(cfg, fake, monkeypatch):
    path = setup(cfg, fake, timedelta(days=120), "u1", targets=("t1", "t2"))

    def boom(self, ref, value, version):
        raise RuntimeError("store down")

    monkeypatch.setattr(Aged, "rotate", boom)
    rep = run(path, "apply")
    assert [(a[0], a[3], a[4]) for a in actions(rep)] == [
        ("t1", "ROTATE_SECRET", "failed"), ("t1", "SET_PASSWORD", "skipped"),
        ("t2", "ROTATE_SECRET", "skipped"), ("t2", "SET_PASSWORD", "skipped")]
    assert Aged.store["pw"][:2] == ["old", 3] and fake.calls == [] and report.exit_code(rep) == ExitCode.PARTIAL

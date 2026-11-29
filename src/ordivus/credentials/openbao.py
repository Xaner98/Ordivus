"""Credential Provider ``openbao-kv-v2`` (§10.2, §10.4, §10.6).

Ein Credential pro KV-v2-Pfad (F-04), Feld fest ``password``. Getrennt vom Policy-Adapter
(``ordivus.adapters.openbao``): eigene Konfiguration, eigene Identität.
"""

from datetime import datetime
from pathlib import Path
from urllib.parse import quote

from ordivus import openbao_http
from ordivus.adapters import common
from ordivus.adapters.base import AdapterError, Secret
from ordivus.credentials.base import ABSENT, CONFLICT, PRESENT, UNKNOWN, CredentialError, CredentialProvider, State

FIELD = "password"
K8S_JWT = "/var/run/secrets/kubernetes.io/serviceaccount/token"
# method -> (Pflichtfelder, optionale Felder, Default-Mount)
AUTH = {
    "token": ({"tokenFile"}, set(), None),
    "kubernetes": ({"role"}, {"jwtFile", "mount"}, "kubernetes"),
    "approle": ({"roleId", "secretIdFile"}, {"mount"}, "approle"),
    "jwt": ({"role", "jwtFile"}, {"mount"}, "jwt"),
}


def _str(value) -> bool:
    return isinstance(value, str) and bool(value)


def _segments_ok(path: str) -> bool:
    return not any(part in ("", ".", "..") for part in path.strip("/").split("/"))


def _created(version: dict) -> datetime | None:
    try:
        created = datetime.fromisoformat(version["created_time"])
    except (KeyError, TypeError, ValueError):
        return None
    return created if created.tzinfo else None  # ohne Zeitzone nicht vergleichbar: Alter unbekannt


class OpenBaoKV2Provider(CredentialProvider):
    type = "openbao-kv-v2"
    reports_age = True

    def __init__(self, spec):
        super().__init__(spec)
        # Klartext-HTTP nur im Profil development (Engine prüft das vor der ersten Verbindung).
        self.development_only = spec["endpoint"].startswith("http://")
        self._token: str | None = None
        self._ctx = None

    @classmethod
    def validate(cls, spec):
        errors = [f"unknown field spec.{k}" for k in spec if k not in {"endpoint", "mount", "namespace", "tls", "auth"}]
        endpoint = spec.get("endpoint")
        if not _str(endpoint) or not endpoint.startswith(("https://", "http://")):
            errors.append("spec.endpoint must be an http(s) URL")
        for key in ("mount", "namespace"):
            if key in spec and not _str(spec[key]):
                errors.append(f"spec.{key} must be a non-empty string")
        if _str(spec.get("mount")) and not _segments_ok(spec["mount"]):
            errors.append("spec.mount must not contain empty, '.' or '..' segments")
        tls = spec.get("tls", {})
        if not isinstance(tls, dict) or set(tls) - {"caFile"} or not all(_str(v) for v in tls.values()):
            errors.append("spec.tls must be a mapping with optional string caFile")
        auth = spec.get("auth")
        if not isinstance(auth, dict) or auth.get("method") not in AUTH:
            return [*errors, f"spec.auth.method must be one of {sorted(AUTH)}"]
        required, optional, _ = AUTH[auth["method"]]
        errors += [f"unknown field spec.auth.{k}" for k in auth if k not in required | optional | {"method"}]
        errors += [f"spec.auth.{k} must be a non-empty string" for k in sorted(required | optional)
                   if (k in required or k in auth) and not _str(auth.get(k))]
        return errors

    # --- HTTP und Login --------------------------------------------------------------------------

    def _call(self, method, path, body=None, token=True):
        if self._ctx is None:
            self._ctx = common.tls_context(self.spec.get("tls"))
        return openbao_http.request(self.spec["endpoint"], method, path, self._login() if token else None,
                                    body, self.spec.get("namespace"), self._ctx)

    def _login(self) -> str:
        """Token lazily holen und nur für diesen Lauf im Speicher halten."""
        if self._token:
            return self._token
        auth = self.spec["auth"]
        try:
            if auth["method"] == "token":
                self._token = Path(auth["tokenFile"]).read_text(encoding="utf-8").strip()
                return self._token
            if auth["method"] == "approle":
                body = {"role_id": auth["roleId"],
                        "secret_id": Path(auth["secretIdFile"]).read_text(encoding="utf-8").strip()}
            else:
                body = {"role": auth["role"],
                        "jwt": Path(auth.get("jwtFile", K8S_JWT)).read_text(encoding="utf-8").strip()}
        except OSError as e:
            raise CredentialError(f"openbao auth {auth['method']}: cannot read credential file ({type(e).__name__})") \
                from None
        mount = auth.get("mount", AUTH[auth["method"]][2])
        status, data = self._call("POST", f"auth/{quote(mount)}/login", body, token=False)
        try:
            self._token = openbao_http.check(status, data, f"openbao login ({auth['method']})")["auth"]["client_token"]
        except AdapterError as e:
            raise CredentialError(str(e)) from None
        except (KeyError, TypeError):
            raise CredentialError(f"openbao login ({auth['method']}): no client token in response") from None
        return self._token

    def _mount(self) -> str:
        return quote(self.spec.get("mount", "secret").strip("/"))

    def _path(self, ref, kind):
        if not _segments_ok(ref["path"]):
            raise CredentialError(f"credential path {ref['path']!r} must not contain empty, '.' or '..' segments")
        return f"{self._mount()}/{kind}/{quote(ref['path'].strip('/'))}"

    # --- Vertrag ---------------------------------------------------------------------------------

    def state(self, ref):
        status, body = self._call("GET", self._path(ref, "metadata"))
        if status == 200:
            meta = body.get("data") or {}
            version = (meta.get("versions") or {}).get(str(meta.get("current_version")))
            if version and not version.get("destroyed") and not version.get("deletion_time"):
                return State(PRESENT, version=meta["current_version"], created=_created(version))
            # Metadaten ohne lesbare aktuelle Version: cas=0 schlüge fehl, Wert ist weg → manuell klären.
            return State(CONFLICT, "current version deleted or destroyed; restore or remove the path manually")
        if status != 404:  # 403, 5xx, alles andere: kein Beweis für "fehlt"
            return State(UNKNOWN, f"metadata read returned HTTP {status}")
        # Auf einem KV-v1-Mount ist ".../metadata/<pfad>" nur ein weiterer fehlender Schlüssel: Version prüfen
        status, body = self._call("GET", f"sys/internal/ui/mounts/{self._mount()}")
        mount = body.get("data") or {}
        if status != 200 or mount.get("type") != "kv" or str((mount.get("options") or {}).get("version")) != "2":
            return State(UNKNOWN, f"mount {self.spec.get('mount', 'secret')!r} is not verifiably a KV v2 mount "
                                  f"(HTTP {status})")
        paths = [self._path(ref, "metadata"), self._path(ref, "data")]
        status, body = self._call("POST", "sys/capabilities-self", {"paths": paths})
        caps = body.get("data") or body
        readable = status == 200 and all({"read", "root"} & set(caps.get(p) or []) for p in paths)
        return ABSENT if readable else State(UNKNOWN, "metadata not found, but read capability on the path is "
                                                      "missing or unverifiable")

    def read(self, ref):
        try:
            data = openbao_http.check(*self._call("GET", self._path(ref, "data")), f"read {ref['path']!r}")
            value = data["data"]["data"][FIELD]
        except AdapterError as e:
            raise CredentialError(str(e)) from None
        except (KeyError, TypeError):
            raise CredentialError(f"credential {ref['path']!r} has no string field {FIELD!r}") from None
        if not isinstance(value, str):
            raise CredentialError(f"credential {ref['path']!r} has no string field {FIELD!r}")
        return Secret(value)

    def _write(self, ref, value, cas: int, what: str) -> bool:
        """KV-v2-Write mit CAS; False, wenn eine andere Version inzwischen aktuell ist."""
        body = {"options": {"cas": cas}, "data": {FIELD: value.reveal()}}
        try:
            status, data = self._call("POST", self._path(ref, "data"), body)
            if status == 400 and "check-and-set" in " ".join(str(e) for e in data.get("errors", [])):
                return False
            openbao_http.check(status, data, f"{what} {ref['path']!r}")
        except AdapterError as e:
            raise CredentialError(str(e)) from None
        return True

    def create_if_absent(self, ref, value):
        # konkurrierender Lauf war schneller: dessen Wert gilt, nie überschreiben
        return value if self._write(ref, value, 0, "create") else self.read(ref)

    def rotate(self, ref, value, version):
        return self._write(ref, value, version, "rotate")

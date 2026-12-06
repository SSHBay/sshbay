"""Closed, bounded wire protocol for isolated Ubuntu action qualification."""

import base64
from datetime import datetime, timezone
import hashlib
import json
import re
import uuid

SERVICE = "sshbay-qualification.service"
PACKAGE = "sshbay-qualification-data"
UBUNTU_PACKAGE = "distro-info-data"
ROOT = "/var/lib/sshbay-actions"
CODE = "/usr/local/lib/sshbay-actions"
SOURCE_LIST = "/etc/apt/sources.list.d/sshbay-qualification.list"
MAX_INPUT = 16384
MAX_MANIFEST = 8192
KINDS = {"aptRefresh": [], "packageUpdate": [PACKAGE], "serviceRestart": [SERVICE]}


def valid_targets(kind: str, targets: list[str]) -> bool:
    return (isinstance(kind, str) and kind in KINDS and type(targets) is list
            and (targets == KINDS[kind] or kind == "packageUpdate" and targets == [UBUNTU_PACKAGE]))


class Rejected(Exception):
    def __init__(self, code: str, detail: str | None = None):
        self.code = code
        if isinstance(detail, str):
            clean = "".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in detail).strip()
            self.detail = clean[:240] if clean else None
        else:
            self.detail = None
        super().__init__(code)


FAILURE_STAGES = {"preconditions", "execution", "locks", "resolve", "fetch", "commit", "postInventory",
                  "postPayload", "postControls", "postTriggers", "postConfiguration", "postArtifacts", "postAudit"}
FAILURE_CODES = {"unexpectedFailure", "approvalExpired", "invalidRequest", "evidenceChanged", "verificationFailed",
                 "aptSandboxDisabled", "unsafeArchiveCache", "aptConfigurationChanged", "triggerStateChanged",
                 "aptHooksChanged", "unqualifiedAptConfiguration", "unqualifiedDpkgConfiguration", "packageManagerBusy",
                 "packageUnavailable", "packageStateInvalid", "heldPackage", "noEligibleUpdate", "unqualifiedPackage",
                 "packageAlreadyCurrent", "packagePhased", "packageRequiresRemoval", "packagePinnedBlocked",
                 "packageDependencyConflict",
                 "unqualifiedTransaction", "unqualifiedOrigin", "archivePolicyChanged", "repositoryPolicyChanged",
                 "unqualifiedPackageScripts", "unqualifiedFileTrigger", "pendingTriggers", "invalidTriggerState",
                 "installedControlsChanged", "installedPayloadChanged", "unqualifiedAutoMarks", "ubuntuProfileExpired",
                 "ubuntuProfileUnavailable", "ubuntuProvenanceChanged", "invalidUbuntuPolicy", "invalidUbuntuProvenance",
                 "unqualifiedPlatform", "invalidIndexState", "unsafeIndexLink", "unsafePath", "unsafePayloadPath", "invalidAptHooks", "fileTooLarge",
                 "serviceIdentityUnavailable", "unitPolicyChanged", "unitNotRunning", "unitIdentityUnavailable",
                 "commandFailed", "commandTimeout", "commandOutputLimit", "packageOutcomeUnknown", "preconditionsUnavailable",
                 "sshdPolicyDisabled", "sshdUnsupportedVersion", "sshdAlreadyPqEnabled", "sshdConfigInvalid", "sshdDropInUnsafe"}


class ActionFailure(Rejected):
    def __init__(self, code: str, stage: str = "execution"):
        super().__init__(code)
        self.stage = stage if stage in FAILURE_STAGES else "execution"


class EffectNotStarted(ActionFailure):
    """A backend proved it failed before dispatching any target effect."""

    def __init__(self, code: str, stage: str = "preconditions"):
        super().__init__(code, stage)


class DefiniteFailure(ActionFailure):
    """A production command terminated and host invariants (dpkg / unit job) remain clean."""

    def __init__(self, code: str, stage: str = "execution"):
        super().__init__(code, stage)


def failure_detail(error: Exception, stage: str, effect_possible: bool) -> str:
    code = error.code if isinstance(error, Rejected) and error.code in FAILURE_CODES else "unexpectedFailure"
    observed_stage = error.stage if isinstance(error, ActionFailure) else stage
    return canonical({"protocol": 1, "stage": observed_stage if observed_stage in FAILURE_STAGES else "execution",
                      "code": code, "effectPossible": effect_possible}).decode("ascii")


def require(condition: bool, code: str = "invalidRequest", detail: str | None = None) -> None:
    if not condition:
        raise Rejected(code, detail)


def _pairs(items: list) -> dict:
    result = {}
    for key, value in items:
        require(key not in result)
        result[key] = value
    return result


def read_json(data: bytes, limit: int = MAX_INPUT) -> dict:
    require(isinstance(data, bytes) and 0 < len(data) <= limit)
    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(Rejected("invalidRequest")))
    except (ValueError, UnicodeError, RecursionError) as error:
        raise Rejected("invalidRequest") from error
    require(type(value) is dict)
    return value


def canonical(value: dict) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode("ascii")


def digest(value: dict) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def exact_fields(value: dict, names: set[str]) -> None:
    require(set(value) == names)


def machine_id(value: str) -> None:
    require(isinstance(value, str) and re.fullmatch("[0-9a-f]{32}", value) is not None)


def operation_id(value: str) -> None:
    try:
        require(isinstance(value, str) and str(uuid.UUID(value)) == value)
    except (ValueError, AttributeError) as error:
        raise Rejected("invalidRequest") from error


def expiry(value: str, now: datetime | None = None) -> datetime:
    try:
        require(isinstance(value, str) and len(value) <= 40)
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        require(parsed.tzinfo is not None)
    except ValueError as error:
        raise Rejected("invalidRequest") from error
    if now is not None:
        require(0 < (parsed - now).total_seconds() <= 300, "approvalExpired")
    return parsed


def decode_request(data: bytes, production: bool = False) -> dict:
    value = read_json(data)
    require(type(value.get("protocol")) is int and value["protocol"] == 1)
    machine_id(value.get("machineId"))
    verb = value.get("verb")
    common = {"protocol", "verb", "machineId"}
    if verb == "capabilities" and production:
        exact_fields(value, common)
    elif verb == "localProbe" and production:
        exact_fields(value, common | {"url"})
        from production_policy import valid_local_probe_url
        require(valid_local_probe_url(value.get("url")))
    elif verb == "inspect":
        exact_fields(value, common | {"kind", "targets"})
        if production:
            from production_policy import valid_production_targets
            require(valid_production_targets(value.get("kind"), value.get("targets")))
        else:
            require(valid_targets(value.get("kind"), value.get("targets")))
    elif verb in ("accept", "status"):
        exact_fields(value, common | {"operationId", "manifestHash"} |
                     ({"expiresAt", "revision"} if verb == "accept" else set()))
        operation_id(value["operationId"])
        require(isinstance(value["manifestHash"], str) and
                re.fullmatch("[a-fA-F0-9]{64}", value["manifestHash"]) is not None)
        if verb == "accept":
            expiry(value["expiresAt"])
            decode_revision(value["revision"], production=production)
    else:
        raise Rejected("invalidRequest")
    return value


def encode_revision(manifest: dict) -> str:
    data = canonical(manifest)
    require(len(data) <= MAX_MANIFEST, "manifestTooLarge")
    return base64.b64encode(data).decode("ascii")


def decode_revision(value: str, production: bool = False) -> dict:
    require(isinstance(value, str) and 0 < len(value) <= 11000)
    try:
        data = base64.b64decode(value, validate=True)
        manifest = read_json(data, MAX_MANIFEST)
    except (ValueError, UnicodeError) as error:
        raise Rejected("invalidRequest") from error
    require(base64.b64encode(data).decode("ascii") == value and canonical(manifest) == data)
    exact_fields(manifest, {"protocol", "machineId", "bootId", "policyHash", "kind", "targets", "baseline"})
    require(type(manifest["protocol"]) is int and manifest["protocol"] == 1)
    machine_id(manifest["machineId"])
    if production:
        from production_policy import valid_production_targets
        require(valid_production_targets(manifest["kind"], manifest["targets"]))
    else:
        require(valid_targets(manifest["kind"], manifest["targets"]))
    require(type(manifest["baseline"]) is dict)
    require(isinstance(manifest["policyHash"], str) and
            re.fullmatch("[0-9a-f]{64}", manifest["policyHash"]) is not None)
    operation_id(manifest["bootId"])
    return manifest

"""Pod security admission: document intake, level policy and admission state.

A pod record is a semicolon separated ``key=value`` list.  Six boolean flags
plus the declared capabilities and volumes are checked against the level
named by the record.  The record digest is order independent.

``evaluate`` walks parse, name, namespace, level, digest, flags, capabilities,
volumes, state and settle in that order.
"""

from __future__ import annotations

import hashlib
import hmac

VERSION = "1"
MAX_FIELDS = 14
MAX_NAME = 63
MAX_CAPS = 8
MAX_VOLUMES = 8
LEVELS = ("privileged", "baseline", "restricted")
FLAGS = (
    "privileged",
    "hostnetwork",
    "hostpid",
    "runasnonroot",
    "readonlyrootfs",
    "allowprivilegeescalation",
)
KNOWN_CAPS = ("NET_BIND_SERVICE", "CHOWN", "MKNOD", "NET_RAW", "SYS_ADMIN", "SYS_TIME")
KNOWN_VOLUMES = (
    "configMap",
    "secret",
    "emptyDir",
    "downwardAPI",
    "projected",
    "ephemeral",
    "persistentVolumeClaim",
    "hostPath",
)
STATES = ("pending", "admitted", "rejected", "quarantined")
EVENTS = ("admit", "reject", "quarantine", "release")
TERMINAL = ("quarantined",)
_HEX = set("0123456789abcdef")
_NS_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")
_REQUIRED = ("name", "namespace", "level", "capabilities", "volumes")
_ALLOWED_CAPS = {
    "privileged": KNOWN_CAPS,
    "baseline": ("NET_BIND_SERVICE", "CHOWN", "MKNOD"),
    "restricted": ("NET_BIND_SERVICE",),
}
_ALLOWED_VOLUMES = {
    "privileged": KNOWN_VOLUMES,
    "baseline": (
        "configMap",
        "secret",
        "emptyDir",
        "downwardAPI",
        "projected",
        "ephemeral",
        "persistentVolumeClaim",
    ),
    "restricted": ("configMap", "secret", "emptyDir", "downwardAPI", "projected", "ephemeral"),
}
_REQUIRED_FLAGS = {
    "privileged": (),
    "baseline": (
        ("privileged", False),
        ("hostnetwork", False),
        ("hostpid", False),
    ),
    "restricted": (
        ("privileged", False),
        ("hostnetwork", False),
        ("hostpid", False),
        ("runasnonroot", True),
        ("readonlyrootfs", True),
        ("allowprivilegeescalation", False),
    ),
}
_TRANSITIONS = {
    ("pending", "admit"): "admitted",
    ("pending", "reject"): "rejected",
    ("admitted", "quarantine"): "quarantined",
    ("rejected", "release"): "pending",
}
_NEED_STATE = {"admit": "pending", "reject": "pending", "quarantine": "admitted", "release": "rejected"}
_ERROR = "invalid pod record"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "pod": None,
    "namespace": None,
    "level": None,
    "digest_ok": False,
    "state": None,
}


def _flag(value):
    if value not in ("true", "false"):
        raise ValueError(_ERROR)
    return value == "true"


def _items(value, known, cap):
    items = value.split(",")
    if not 1 <= len(items) <= cap:
        raise ValueError(_ERROR)
    for item in items:
        if item not in known:
            raise ValueError(_ERROR)
    if len(set(items)) != len(items):
        raise ValueError(_ERROR)
    return tuple(items)


def parse_pod(text):
    """Split the record and enforce keys, duplicates, flags and list limits."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in text.split(";"):
        part = part.lstrip()
        if part == "":
            continue
        key, separator, value = part.partition("=")
        key = key.lower()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        if any(ch.isspace() for ch in value) or any(ch.isspace() for ch in key):
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    if len(seen) > MAX_FIELDS:
        raise ValueError(_ERROR)
    for key in _REQUIRED:
        if key not in fields:
            raise ValueError(_ERROR)
    flags = {}
    for name in FLAGS:
        if name not in fields:
            raise ValueError(_ERROR)
        flags[name] = _flag(fields[name])
    digest = fields.get("digest", "").lower()
    if digest and (len(digest) != 64 or not set(digest) <= _HEX):
        raise ValueError(_ERROR)
    return {
        "name": fields["name"],
        "namespace": fields["namespace"],
        "level": fields["level"],
        "flags": flags,
        "capabilities": _items(fields["capabilities"], KNOWN_CAPS, MAX_CAPS),
        "volumes": _items(fields["volumes"], KNOWN_VOLUMES, MAX_VOLUMES),
        "digest": digest,
        "fields": tuple(sorted(seen)),
    }


def normalize_namespace(namespace):
    """Return a DNS label unchanged: lower case, no edge dash, at most 63."""
    if not isinstance(namespace, str):
        raise ValueError(_ERROR)
    value = namespace
    if not 1 <= len(value) <= MAX_NAME:
        raise ValueError(_ERROR)
    if not set(value) <= _NS_CHARS:
        raise ValueError(_ERROR)
    if value[0] == "-" or value[-1] == "-":
        raise ValueError(_ERROR)
    if "--" in value:
        raise ValueError(_ERROR)
    return value


def _level(level):
    if not isinstance(level, str):
        raise ValueError(_ERROR)
    if level not in LEVELS:
        raise ValueError(_ERROR)
    return level


def flag_violations(level, flags):
    """Return the flag names that break the level, in declaration order."""
    level = _level(level)
    broken = []
    for name, expected in _REQUIRED_FLAGS[level]:
        if name not in flags:
            raise ValueError(_ERROR)
        if bool(flags[name]) is not expected:
            broken.append(name)
    return tuple(broken)


def capability_check(level, capabilities):
    """Return the declared capabilities the level does not allow."""
    level = _level(level)
    allowed = _ALLOWED_CAPS[level]
    rejected = []
    for name in capabilities:
        if name not in KNOWN_CAPS:
            raise ValueError(_ERROR)
        if name not in allowed:
            rejected.append(name)
    return tuple(rejected)


def volume_check(level, volumes):
    """Return the declared volumes the level does not allow."""
    level = _level(level)
    allowed = _ALLOWED_VOLUMES[level]
    rejected = []
    for name in volumes:
        if name not in KNOWN_VOLUMES:
            raise ValueError(_ERROR)
        if name not in allowed:
            rejected.append(name)
    return tuple(rejected)


def pod_digest(pod):
    """Return the order independent SHA-256 of the pod policy surface."""
    parts = [
        "name=" + pod["name"],
        "namespace=" + pod["namespace"],
        "level=" + pod["level"],
    ]
    for name in FLAGS:
        parts.append("%s=%s" % (name, "true" if pod["flags"][name] else "false"))
    parts.append("capabilities=" + ",".join(sorted(pod["capabilities"])))
    parts.append("volumes=" + ",".join(sorted(pod["volumes"])))
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def verify_digest(pod, digest):
    """Return True only when the pinned digest equals the computed one."""
    if not isinstance(digest, str) or not digest:
        raise ValueError(_ERROR)
    given = digest.lower()
    if len(given) != 64 or not set(given) <= _HEX:
        return False
    return hmac.compare_digest(given, pod_digest(pod))


def admission_step(state, event):
    """Return the successor state; quarantined is terminal."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic admission verdict."""
    result = dict(_EMPTY)
    try:
        pod = parse_pod(text)
        state = ctx["state"]
        event = ctx["event"]
        digest = ctx["digest"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    result["state"] = state
    result["stage"] = "name"
    result["reason"] = "bad_name"
    try:
        pod_name = normalize_namespace(pod["name"])
    except ValueError:
        return result
    result["pod"] = pod_name
    result["stage"] = "namespace"
    result["reason"] = "bad_namespace"
    try:
        namespace = normalize_namespace(pod["namespace"])
    except ValueError:
        return result
    result["namespace"] = namespace
    result["stage"] = "level"
    result["reason"] = "bad_level"
    try:
        level = _level(pod["level"])
    except ValueError:
        return result
    result["level"] = level
    result["stage"] = "digest"
    result["reason"] = "unsigned"
    try:
        pinned = verify_digest(pod, digest)
    except (ValueError, KeyError, TypeError):
        return result
    if not pinned:
        result["reason"] = "bad_digest"
        return result
    result["digest_ok"] = True
    result["stage"] = "flags"
    result["reason"] = "flagged"
    try:
        broken = flag_violations(level, pod["flags"])
    except (ValueError, KeyError, TypeError):
        return result
    if broken:
        result["reason"] = "flagged:" + broken[0]
        return result
    result["stage"] = "capabilities"
    result["reason"] = "bad_capability"
    try:
        caps = capability_check(level, pod["capabilities"])
    except (ValueError, KeyError, TypeError):
        return result
    if caps:
        result["reason"] = "bad_capability:" + caps[0]
        return result
    result["stage"] = "volumes"
    result["reason"] = "bad_volume"
    try:
        volumes = volume_check(level, pod["volumes"])
    except (ValueError, KeyError, TypeError):
        return result
    if volumes:
        result["reason"] = "bad_volume:" + volumes[0]
        return result
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if _NEED_STATE[event] != state:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = admission_step(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "MAX_FIELDS",
    "LEVELS",
    "FLAGS",
    "KNOWN_CAPS",
    "KNOWN_VOLUMES",
    "STATES",
    "EVENTS",
    "parse_pod",
    "normalize_namespace",
    "flag_violations",
    "capability_check",
    "volume_check",
    "pod_digest",
    "verify_digest",
    "admission_step",
    "evaluate",
]
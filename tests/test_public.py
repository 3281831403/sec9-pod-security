"""Public smoke tests for pod security admission."""

from __future__ import annotations

import hashlib

import pytest

from podsec import (
    admission_step,
    capability_check,
    evaluate,
    flag_violations,
    normalize_namespace,
    parse_pod,
    pod_digest,
    verify_digest,
    volume_check,
)

ORDER = (
    "privileged",
    "hostnetwork",
    "hostpid",
    "runasnonroot",
    "readonlyrootfs",
    "allowprivilegeescalation",
)
TIGHT = {"privileged": False, "hostnetwork": False, "hostpid": False,
         "runasnonroot": True, "readonlyrootfs": True,
         "allowprivilegeescalation": False}


def digest_for(name="api-7f9", ns="payments", level="restricted", flags=TIGHT,
               caps=("NET_BIND_SERVICE",), vols=("configMap", "secret")):
    parts = ["name=" + name, "namespace=" + ns, "level=" + level]
    for flag in ORDER:
        parts.append("%s=%s" % (flag, "true" if flags[flag] else "false"))
    parts.append("capabilities=" + ",".join(sorted(caps)))
    parts.append("volumes=" + ",".join(sorted(vols)))
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def pod(name="api-7f9", ns="payments", level="restricted", flags=TIGHT,
        caps=("NET_BIND_SERVICE",), vols=("configMap", "secret"),
        digest=None, extra=""):
    fields = ["name=" + name, "namespace=" + ns, "level=" + level]
    for flag in ORDER:
        fields.append("%s=%s" % (flag, "true" if flags[flag] else "false"))
    fields.append("capabilities=" + ",".join(caps))
    fields.append("volumes=" + ",".join(vols))
    if digest is None:
        digest = digest_for(name, ns, level, flags, caps, vols)
    return "; ".join(fields) + "; digest=" + digest + extra


CTX = {"state": "pending", "event": "admit"}


def test_record_structure_and_limits() -> None:
    record = parse_pod(pod())
    assert record["level"] == "restricted"
    assert record["flags"]["runasnonroot"] is True
    assert record["capabilities"] == ("NET_BIND_SERVICE",)
    assert record["volumes"] == ("configMap", "secret")
    assert len(record["digest"]) == 64
    with pytest.raises(ValueError):
        parse_pod(pod() + "; name=other")
    with pytest.raises(ValueError):
        parse_pod(pod(extra="; k1=1; k2=2; k3=3; k4=4"))
    with pytest.raises(ValueError):
        parse_pod(pod().replace("runasnonroot=true", "runasnonroot=TRUE"))
    with pytest.raises(ValueError):
        parse_pod(pod(caps=("SYS_MODULE",)))
    with pytest.raises(ValueError):
        parse_pod(pod(caps=("CHOWN", "CHOWN")))
    with pytest.raises(ValueError):
        parse_pod(pod(digest="0" * 63))


def test_namespaces_are_dns_labels() -> None:
    assert normalize_namespace("payments") == "payments"
    assert normalize_namespace("a" * 63) == "a" * 63
    for bad in ("Payments", "-edge", "edge-", "a--b", "a" * 64, "under_score"):
        with pytest.raises(ValueError):
            normalize_namespace(bad)


def test_flag_policy_per_level() -> None:
    assert flag_violations("restricted", TIGHT) == ()
    assert flag_violations("privileged", {name: True for name in ORDER}) == ()
    loose = dict(TIGHT, readonlyrootfs=False)
    assert flag_violations("restricted", loose) == ("readonlyrootfs",)
    loose = dict(TIGHT, runasnonroot=False)
    assert flag_violations("restricted", loose) == ("runasnonroot",)
    base = dict(TIGHT, hostpid=True)
    assert flag_violations("baseline", base) == ("hostpid",)
    with pytest.raises(ValueError):
        flag_violations("strict", TIGHT)


def test_capability_and_volume_policy() -> None:
    assert capability_check("restricted", ("NET_BIND_SERVICE",)) == ()
    assert capability_check("restricted", ("CHOWN",)) == ("CHOWN",)
    assert capability_check("baseline", ("MKNOD",)) == ()
    assert capability_check("privileged", ("SYS_ADMIN",)) == ()
    with pytest.raises(ValueError):
        capability_check("baseline", ("SYS_MODULE",))
    assert volume_check("baseline", ("hostPath",)) == ("hostPath",)
    assert volume_check("restricted", ("persistentVolumeClaim",)) == ("persistentVolumeClaim",)
    assert volume_check("privileged", ("hostPath",)) == ()
    with pytest.raises(ValueError):
        volume_check("baseline", ("nfs",))


def test_digest_and_admission_pipeline() -> None:
    first = parse_pod(pod(level="baseline", caps=("CHOWN", "NET_BIND_SERVICE"), vols=("secret", "configMap")))
    second = parse_pod(pod(level="baseline", caps=("NET_BIND_SERVICE", "CHOWN"), vols=("configMap", "secret")))
    assert pod_digest(first) == pod_digest(second)
    assert verify_digest(first, first["digest"]) is True
    flipped = first["digest"][:-1] + ("0" if first["digest"][-1] != "0" else "1")
    assert verify_digest(first, flipped) is False
    assert admission_step("pending", "admit") == "admitted"
    assert admission_step("rejected", "release") == "pending"
    with pytest.raises(ValueError):
        admission_step("quarantined", "release")
    text = pod()
    out = evaluate(text, dict(CTX, digest=digest_for()))
    assert out == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "pod": "api-7f9",
        "namespace": "payments",
        "level": "restricted",
        "digest_ok": True,
        "state": "admitted",
    }
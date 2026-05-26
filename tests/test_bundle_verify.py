from __future__ import annotations

from copy import deepcopy

from audit_witness.verify import (
    hash_event,
    hash_pair,
    sign_statement,
    verify_bundle,
    verify_event,
)


TENANT_SECRET = "tenant-secret"
GLOBAL_SECRET = "global-secret"
WITNESS_SECRET = "witness-secret"


def _signed_bundle():
    event = {
        "event_id": "evt-1",
        "tenant_id": "tenant-1",
        "agent_id": "agent-1",
        "action": "ticket:read",
        "decision": "ALLOW",
    }
    leaf = hash_event(event)
    event["merkle"] = {"leaf_hash": leaf, "root_hash": leaf, "proof": []}

    global_sibling = "22" * 32
    global_root_hash = hash_pair(leaf, global_sibling)

    tenant_root = {
        "tenant_id": "tenant-1",
        "root_hash": leaf,
        "tree_size": 1,
        "global_proof": [{"position": "right", "hash": global_sibling}],
    }
    tenant_root["signature"] = sign_statement(
        tenant_root,
        key_id="tenant-key",
        secret=TENANT_SECRET,
    )

    global_root = {
        "root_hash": global_root_hash,
        "tree_size": 8,
        "epoch": "2026-05-26T00:00:00Z",
    }
    global_root["signature"] = sign_statement(
        global_root,
        key_id="global-key",
        secret=GLOBAL_SECRET,
    )

    witness = {
        "log_id": "rekor-compatible-log",
        "root_hash": global_root_hash,
        "integrated_time": "2026-05-26T00:00:05Z",
    }
    witness["signature"] = sign_statement(
        witness,
        key_id="witness-key",
        secret=WITNESS_SECRET,
    )

    return {
        "version": "meshguard.audit.bundle.v1",
        "events": [event],
        "tenant_root": tenant_root,
        "global_root": global_root,
        "witness": witness,
    }


def _keyring():
    return {
        "keys": {
            "tenant-key": {"secret": TENANT_SECRET},
            "global-key": {"secret": GLOBAL_SECRET},
            "witness-key": {"secret": WITNESS_SECRET},
        }
    }


def test_verifies_signed_bundle_roots_and_witness() -> None:
    report = verify_bundle(_signed_bundle(), keyring=_keyring())

    assert report.verified
    assert report.event_count == 1
    assert report.witness_log_id == "rekor-compatible-log"


def test_tampered_event_payload_fails_leaf_hash_check() -> None:
    bundle = _signed_bundle()
    bundle["events"][0]["decision"] = "DENY"

    report = verify_bundle(bundle, keyring=_keyring())

    assert not report.verified
    assert "event leaf hash mismatch" in report.errors[0]
    assert not verify_event(bundle["events"][0])


def test_tampered_tenant_root_signature_fails() -> None:
    bundle = _signed_bundle()
    bundle["tenant_root"]["tree_size"] = 2

    report = verify_bundle(bundle, keyring=_keyring())

    assert not report.verified
    assert "tenant_root signature verification failed" in report.errors[0]


def test_tenant_root_must_be_included_in_global_root() -> None:
    bundle = deepcopy(_signed_bundle())
    bundle["tenant_root"]["global_proof"][0]["hash"] = "33" * 32
    tenant_statement = {k: v for k, v in bundle["tenant_root"].items() if k != "signature"}
    bundle["tenant_root"]["signature"] = sign_statement(
        tenant_statement,
        key_id="tenant-key",
        secret=TENANT_SECRET,
    )

    report = verify_bundle(bundle, keyring=_keyring())

    assert not report.verified
    assert "tenant root is not included in global root" in report.errors[0]

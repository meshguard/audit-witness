from __future__ import annotations

import argparse
import base64
import binascii
import hmac
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping


class VerificationError(ValueError):
    pass


@dataclass(frozen=True)
class VerificationReport:
    verified: bool
    event_count: int
    tenant_root_hash: str = ""
    global_root_hash: str = ""
    witness_log_id: str = ""
    errors: tuple[str, ...] = field(default_factory=tuple)


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def hash_event(event: dict[str, Any]) -> str:
    event_without_proof = {
        k: v for k, v in event.items() if k not in {"merkle", "witness", "signature", "signatures"}
    }
    return hashlib.sha256(canonical_json(event_without_proof)).hexdigest()


def hash_pair(left: str, right: str) -> str:
    _require_hex_digest(left, "left hash")
    _require_hex_digest(right, "right hash")
    return hashlib.sha256(bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def verify_inclusion(leaf_hash: str, proof: list[dict[str, str]], root_hash: str) -> bool:
    _require_hex_digest(leaf_hash, "leaf hash")
    _require_hex_digest(root_hash, "root hash")
    current = leaf_hash
    for item in proof:
        sibling = str(item["hash"])
        _require_hex_digest(sibling, "proof sibling hash")
        position = item["position"]
        if position == "left":
            current = hash_pair(sibling, current)
        elif position == "right":
            current = hash_pair(current, sibling)
        else:
            raise VerificationError(f"invalid proof position: {position}")
    return current == root_hash


def verify_event(event: dict[str, Any]) -> bool:
    try:
        verify_event_or_raise(event)
    except VerificationError:
        return False
    return True


def verify_event_or_raise(event: Mapping[str, Any], *, expected_root: str = "") -> str:
    merkle = _mapping(event.get("merkle") or {}, "event merkle")
    expected_leaf = hash_event(dict(event))
    leaf_hash = str(merkle.get("leaf_hash") or expected_leaf)
    _require_equal(leaf_hash, expected_leaf, "event leaf hash mismatch")

    root_hash = str(merkle.get("root_hash") or "")
    proof = merkle.get("proof") or []
    if not root_hash:
        if expected_root:
            raise VerificationError("event is missing a merkle root")
        return leaf_hash
    if not isinstance(proof, list):
        raise VerificationError("event merkle proof must be a list")
    if expected_root:
        _require_equal(root_hash, expected_root, "event root does not match tenant root")
    if not verify_inclusion(leaf_hash, proof, root_hash):
        raise VerificationError("event merkle inclusion proof failed")
    return root_hash


def verify_bundle(
    bundle: Mapping[str, Any],
    *,
    keyring: Mapping[str, Any] | None = None,
) -> VerificationReport:
    errors: list[str] = []
    try:
        events = bundle.get("events") or []
        if not isinstance(events, list):
            raise VerificationError("bundle events must be a list")

        tenant_root = _mapping(bundle.get("tenant_root") or {}, "tenant_root")
        tenant_root_hash = str(tenant_root.get("root_hash") or "")
        _require_hex_digest(tenant_root_hash, "tenant root hash")

        for event in events:
            if not isinstance(event, Mapping):
                raise VerificationError("bundle event must be an object")
            verify_event_or_raise(event, expected_root=tenant_root_hash)

        global_root = _mapping(bundle.get("global_root") or {}, "global_root")
        global_root_hash = str(global_root.get("root_hash") or "")
        if global_root_hash:
            _require_hex_digest(global_root_hash, "global root hash")
            proof = tenant_root.get("global_proof") or []
            if not isinstance(proof, list):
                raise VerificationError("tenant global proof must be a list")
            if not verify_inclusion(tenant_root_hash, proof, global_root_hash):
                raise VerificationError("tenant root is not included in global root")

        if keyring:
            _verify_signed_object(tenant_root, keyring, "tenant_root")
            if global_root:
                _verify_signed_object(global_root, keyring, "global_root")

        witness = _mapping(bundle.get("witness") or {}, "witness")
        witness_root = str(witness.get("root_hash") or "")
        if witness:
            if global_root_hash:
                _require_equal(witness_root, global_root_hash, "witness root does not match global root")
            elif tenant_root_hash:
                _require_equal(witness_root, tenant_root_hash, "witness root does not match tenant root")
            if not witness.get("log_id"):
                raise VerificationError("witness metadata must include log_id")
            if not witness.get("integrated_time"):
                raise VerificationError("witness metadata must include integrated_time")
            if keyring and witness.get("signature"):
                _verify_signed_object(witness, keyring, "witness")

        return VerificationReport(
            verified=True,
            event_count=len(events),
            tenant_root_hash=tenant_root_hash,
            global_root_hash=global_root_hash,
            witness_log_id=str(witness.get("log_id") or ""),
        )
    except VerificationError as exc:
        errors.append(str(exc))
        return VerificationReport(verified=False, event_count=0, errors=tuple(errors))


def load_keyring(path: str | Path | None) -> dict[str, Any]:
    if not path:
        return {}
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise VerificationError("keyring must be a JSON object")
    return data


def sign_statement(
    statement: Mapping[str, Any],
    *,
    key_id: str,
    secret: bytes | str,
    algorithm: str = "hmac-sha256",
) -> dict[str, str]:
    if algorithm != "hmac-sha256":
        raise VerificationError("test signing helper supports hmac-sha256 only")
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    signature = hmac.new(secret_bytes, canonical_json(statement), hashlib.sha256).digest()
    return {
        "algorithm": algorithm,
        "key_id": key_id,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def _verify_signed_object(
    value: Mapping[str, Any],
    keyring: Mapping[str, Any],
    label: str,
) -> None:
    signature = _mapping(value.get("signature") or {}, f"{label} signature")
    if not signature:
        raise VerificationError(f"{label} is missing a signature")
    statement = {k: v for k, v in value.items() if k != "signature"}
    _verify_signature(statement, signature, keyring, label)


def _verify_signature(
    statement: Mapping[str, Any],
    signature: Mapping[str, Any],
    keyring: Mapping[str, Any],
    label: str,
) -> None:
    algorithm = str(signature.get("algorithm") or "").lower()
    key_id = str(signature.get("key_id") or "")
    encoded_signature = str(signature.get("signature") or "")
    if not key_id:
        raise VerificationError(f"{label} signature is missing key_id")
    key = _lookup_key(keyring, key_id)
    message = canonical_json(statement)
    try:
        signature_bytes = base64.b64decode(encoded_signature, validate=True)
    except binascii.Error as exc:
        raise VerificationError(f"{label} signature is not valid base64") from exc

    if algorithm == "hmac-sha256":
        secret = _key_material_bytes(key)
        expected = hmac.new(secret, message, hashlib.sha256).digest()
        if not hmac.compare_digest(signature_bytes, expected):
            raise VerificationError(f"{label} signature verification failed")
        return

    if algorithm == "ed25519":
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        except ImportError as exc:
            raise VerificationError(
                "ed25519 verification requires the optional cryptography dependency"
            ) from exc
        public_key = Ed25519PublicKey.from_public_bytes(_key_material_bytes(key))
        public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        try:
            public_key.verify(signature_bytes, message)
        except Exception as exc:
            raise VerificationError(f"{label} signature verification failed") from exc
        return

    raise VerificationError(f"unsupported signature algorithm: {algorithm}")


def _lookup_key(keyring: Mapping[str, Any], key_id: str) -> Any:
    if key_id in keyring:
        return keyring[key_id]
    keys = keyring.get("keys")
    if isinstance(keys, Mapping) and key_id in keys:
        return keys[key_id]
    raise VerificationError(f"key {key_id} was not found in keyring")


def _key_material_bytes(key: Any) -> bytes:
    if isinstance(key, bytes):
        return key
    if isinstance(key, str):
        return key.encode("utf-8")
    if isinstance(key, Mapping):
        material = key.get("secret") or key.get("public_key") or key.get("key")
        encoding = str(key.get("encoding") or "utf-8")
        if not isinstance(material, str):
            raise VerificationError("key material must be a string")
        if encoding == "base64":
            return base64.b64decode(material, validate=True)
        if encoding in {"utf-8", "utf8"}:
            return material.encode("utf-8")
    raise VerificationError("unsupported key material")


def _mapping(value: Any, label: str) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise VerificationError(f"{label} must be an object")
    return value


def _require_hex_digest(value: str, label: str) -> None:
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise VerificationError(f"{label} must be hex encoded") from exc
    if len(raw) != 32:
        raise VerificationError(f"{label} must be a sha256 digest")


def _require_equal(actual: str, expected: str, message: str) -> None:
    if actual != expected:
        raise VerificationError(message)


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify a MeshGuard audit event or bundle")
    parser.add_argument("path", help="Path to an audit event JSON file")
    parser.add_argument("--keyring", help="Optional JSON keyring for signed roots")
    args = parser.parse_args()
    payload = json.loads(Path(args.path).read_text(encoding="utf-8"))
    keyring = load_keyring(args.keyring)
    if isinstance(payload, Mapping) and "events" in payload:
        report = verify_bundle(payload, keyring=keyring)
        if report.verified:
            print(
                "OK "
                f"events={report.event_count} "
                f"tenant_root={report.tenant_root_hash} "
                f"global_root={report.global_root_hash}"
            )
            return
        raise SystemExit(f"verification failed: {'; '.join(report.errors)}")

    if verify_event(payload):
        print("OK")
        return
    raise SystemExit("verification failed")

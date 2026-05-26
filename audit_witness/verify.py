from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def hash_event(event: dict[str, Any]) -> str:
    event_without_proof = {k: v for k, v in event.items() if k not in {"merkle", "witness"}}
    return hashlib.sha256(canonical_json(event_without_proof)).hexdigest()


def hash_pair(left: str, right: str) -> str:
    return hashlib.sha256(bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def verify_inclusion(leaf_hash: str, proof: list[dict[str, str]], root_hash: str) -> bool:
    current = leaf_hash
    for item in proof:
        sibling = item["hash"]
        if item["position"] == "left":
            current = hash_pair(sibling, current)
        elif item["position"] == "right":
            current = hash_pair(current, sibling)
        else:
            raise ValueError(f"invalid proof position: {item['position']}")
    return current == root_hash


def verify_event(event: dict[str, Any]) -> bool:
    merkle = event.get("merkle") or {}
    leaf_hash = merkle.get("leaf_hash") or hash_event(event)
    root_hash = merkle.get("root_hash")
    proof = merkle.get("proof") or []
    if not root_hash:
        return leaf_hash == hash_event(event)
    return leaf_hash == hash_event(event) and verify_inclusion(leaf_hash, proof, root_hash)


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify a MeshGuard audit event or bundle")
    parser.add_argument("path", help="Path to an audit event JSON file")
    args = parser.parse_args()
    event = json.loads(Path(args.path).read_text(encoding="utf-8"))
    if verify_event(event):
        print("OK")
    else:
        raise SystemExit("verification failed")

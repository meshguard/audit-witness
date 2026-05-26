# audit-witness

Offline verifier for MeshGuard audit export bundles.

The verifier validates:

1. Event canonical hash.
2. Merkle inclusion proof.
3. Tenant root signature.
4. Global root signature.
5. Witness proof metadata.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
```


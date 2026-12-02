"""Deterministic built-in Ed25519 drill keys.

Every key is derived from a fixed label via SHA-512, so the whole drill is
reproducible offline with no entropy source and no third-party library.
The first three keys are the initial signers; the rest are spare keys that a
rotation proposal may install.  Private keys live only in this drill process -
they are never written to SQLite.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from . import ed25519


@dataclass(frozen=True)
class DrillKey:
    label: str
    seed: bytes
    public_key_hex: str

    @property
    def public_key(self) -> bytes:
        return bytes.fromhex(self.public_key_hex)

    def sign(self, message: bytes) -> bytes:
        return ed25519.sign(self.seed, message)


def _seed_for(label: str) -> bytes:
    return hashlib.sha512(b"multisig-drill-key:" + label.encode()).digest()[:32]


def _build(label: str) -> DrillKey:
    seed = _seed_for(label)
    return DrillKey(label=label, seed=seed,
                    public_key_hex=ed25519.public_key_from_seed(seed).hex())


# Labels are stable identifiers; do not renumber them - stored proposals refer
# to these public keys, and renumbering would change the deterministic mapping.
KEY_LABELS = [f"key{i}" for i in range(1, 10)]

BUILTIN_KEYS: dict[str, DrillKey] = {label: _build(label) for label in KEY_LABELS}

# Label -> public key hex, exposed to the UI as the set of usable drill keys.
KEY_DIRECTORY: dict[str, str] = {
    label: key.public_key_hex for label, key in BUILTIN_KEYS.items()
}

# Reverse lookup: public key hex -> label (for friendlier UI output).
LABEL_BY_PUBKEY: dict[str, str] = {
    key.public_key_hex: label for label, key in BUILTIN_KEYS.items()
}

INITIAL_SIGNER_LABELS = ["key1", "key2", "key3"]
INITIAL_SIGNER_PUBKEYS = [
    BUILTIN_KEYS[label].public_key_hex for label in INITIAL_SIGNER_LABELS
]


def key_for_pubkey(public_key_hex: str) -> DrillKey | None:
    label = LABEL_BY_PUBKEY.get(public_key_hex.lower())
    return BUILTIN_KEYS[label] if label else None

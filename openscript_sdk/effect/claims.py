"""What a person signs when they approve a call.

A claim names one ask, the caller it came from, the call and the bytes. The
signature over it is the approval. Change any field and the signature no
longer verifies, so one approval cannot be moved to another agent, another
call, or other bytes under the same name.

Ed25519, from the `cryptography` package. The private key never leaves the
person's machine. Whoever holds only the public key can check an approval and
cannot make one, which is why the gateway may run somewhere less trusted than
the person.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

#: Separates these signatures from any other use of the same key.
DOMAIN = b"openscript-effect:v2|"


def content_digest(body: bytes) -> str:
    """The SHA-256 of the exact bytes an effect would send."""
    return hashlib.sha256(body).hexdigest()


@dataclass(frozen=True)
class Claim:
    """One approval: this caller may make this call with these bytes, once."""

    ask: str  # the ask's id; it is spent with the first use
    agent: str  # who asked, as the gateway learned it, not as the agent says
    sandbox: str  # where from, as the platform reports it; "" if it does not
    call: str  # action_hash of the tool and its arguments
    content: str  # content_digest of the bytes
    expires: int  # unix seconds; no use at or after this

    def message(self) -> bytes:
        return DOMAIN + json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode()


def new_key() -> tuple[str, str]:
    """A new key pair as hex: (private, public). Keep the first off the gateway."""
    private = Ed25519PrivateKey.generate()
    return private.private_bytes_raw().hex(), private.public_key().public_bytes_raw().hex()


def sign(private_hex: str, claim: Claim) -> str:
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_hex))
    return key.sign(claim.message()).hex()


def verify(public_hex: str, claim: Claim, signature: str) -> bool:
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_hex))
        key.verify(bytes.fromhex(signature), claim.message())
    except (InvalidSignature, ValueError):
        return False
    return True

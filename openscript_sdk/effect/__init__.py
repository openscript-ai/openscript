"""The effect side: an irreversible call is applied only with a person's signature.

Everything else in this package checks a call before it leaves the agent's
process, and an agent that can run code can go round that. This stands where
the effect happens, outside anything the agent controls, and applies a call
only if a person signed that exact call, those exact bytes, for that caller,
once. docs/threat-model-archil.md lists the paths it is meant to close.

    pip install "openscript-sdk[effect]"

The parts, each in its own module:

- claims: what a person signs, and the signature. The private key stays with
  the person. The gateway holds only the public half, so it cannot approve.
- ledger: an append-only, hash-chained file. It is also the spent set.
- gateway: the checks, in order, and the record of every call it saw.
- server: the gateway over HTTP.
- client: one standard-library file for the agent's side.
"""

from openscript_sdk.effect.claims import Claim, content_digest, new_key, sign, verify
from openscript_sdk.effect.gateway import Ask, Gateway, Outcome, Refusal
from openscript_sdk.effect.ledger import ChainBroken, Ledger, Spent, verify_chain

__all__ = [
    "Ask",
    "ChainBroken",
    "Claim",
    "Gateway",
    "Ledger",
    "Outcome",
    "Refusal",
    "Spent",
    "content_digest",
    "new_key",
    "sign",
    "verify",
    "verify_chain",
]

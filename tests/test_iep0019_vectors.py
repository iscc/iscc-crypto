"""Test vectors of IEP-0019 (ISCC Signature). Conforming implementations must reproduce these signatures."""

import jcs
import pytest

from iscc_crypto.keys import key_from_secret
from iscc_crypto.signing import SigType, sign_json
from iscc_crypto.verifying import verify_json

SECRET_KEY = "z3u2So9EAtuYVuxGog4F2ksFGws8YT7pBPs4xyRbv3NJgrNA"
PUBLIC_KEY = "z6MkpFpVngrAUTSY6PagXa1x27qZqgdmmy3ZNWSBgyFSvBSx"
CONTROLLER = "did:web:crypto.iscc.codes:alice"

VECTORS = {
    SigType.PROOF_ONLY: (
        '{"hello":"world","signature":{"version":"ISCC-SIG v1.0"}}',
        "z5mGkSPsC8bSah37m7RfPsBDYSCWnJQbQYBAZQD9r2THDhSJqN5uzsXD2fvnKMswjCs6rMgwS4QK9z712GgdDceSu",
    ),
    SigType.SELF_VERIFYING: (
        (
            '{"hello":"world","signature":{"pubkey":"z6MkpFpVngrAUTSY6PagXa1x27qZqgdmmy3ZNWSBgyFSvBSx",'
            '"version":"ISCC-SIG v1.0"}}'
        ),
        "z5D274u1mgx4zgWgDZb2iJJJMGTPwDh6EgJjFdcTSwyXMH13Sb4HqmBF9JJRFTr7NJnpxHb2d4uvLZngdAoMeFDnk",
    ),
    SigType.IDENTITY_BOUND: (
        (
            '{"hello":"world","signature":{"controller":"did:web:crypto.iscc.codes:alice",'
            '"pubkey":"z6MkpFpVngrAUTSY6PagXa1x27qZqgdmmy3ZNWSBgyFSvBSx","version":"ISCC-SIG v1.0"}}'
        ),
        "z52f1T5wnmgAWVFz84PmCzF74s6PQRaSFZxo4GzBfEaZ95P4nMgvJVN37BHNxjjyxuUmGmptoAP8kBDxZ3C7XhoJP",
    ),
}

DOCS_EXAMPLE = {
    "@context": "http://purl.org/iscc/context",
    "@type": "VideoObject",
    "$schema": "http://purl.org/iscc/schema",
    "iscc": "ISCC:KACYPXW445FTYNJ3CYSXHAFJMA2HUWULUNRFE3BLHRSCXYH2M5AEGQY",
    "name": "The Never Ending Story",
    "description": "a 1984 fantasy film co-written and directed by *Wolfgang Petersen*",
}
DOCS_EXAMPLE_PROOF = "z3fVSTAfmNZTp1unwoXsyQa9sUx7gAxaZVavBLEPA5muup5ukxbCrirS8jcuhKzvQ3kp6UCJz2RA5wkZhYZ49o5wr"


def test_iep0019_keypair():
    # type: () -> None
    """The published secret key yields the published public key."""
    assert key_from_secret(SECRET_KEY, controller=CONTROLLER).public_key == PUBLIC_KEY


@pytest.mark.parametrize("sigtype", list(VECTORS), ids=lambda st: st.name)
def test_iep0019_vector(sigtype):
    # type: (SigType) -> None
    """Signing {"hello": "world"} reproduces the canonical payload and proof of the IEP test vector."""
    payload, proof = VECTORS[sigtype]
    keypair = key_from_secret(SECRET_KEY, controller=CONTROLLER)
    signed = sign_json({"hello": "world"}, keypair, sigtype=sigtype)
    unsigned = {**signed, "signature": {k: v for k, v in signed["signature"].items() if k != "proof"}}
    assert jcs.canonicalize(unsigned).decode() == payload
    assert signed["signature"]["proof"] == proof
    assert verify_json(signed, public_key=PUBLIC_KEY).signature_valid is True


def test_docs_example_signature():
    # type: () -> None
    """The IDENTITY_BOUND example in docs/iscc-sig-spec.md reproduces."""
    keypair = key_from_secret(SECRET_KEY, controller=CONTROLLER)
    signed = sign_json(DOCS_EXAMPLE, keypair, sigtype=SigType.IDENTITY_BOUND)
    assert signed["signature"]["proof"] == DOCS_EXAMPLE_PROOF
    assert verify_json(signed, identity_doc=keypair.controller_document).identity_verified is True

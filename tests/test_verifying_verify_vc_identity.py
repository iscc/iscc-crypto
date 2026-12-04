"""Tests for verify_vc with identity documents (did:web verificationMethods such as ISCC-HUB receipts)."""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from iscc_crypto.keys import key_generate
from iscc_crypto.signing import sign_vc
from iscc_crypto.verifying import VerificationError, verify_vc

DATA = Path(__file__).parent / "data"


@pytest.fixture
def hub_receipt():
    # type: () -> dict
    """Real ISCC-HUB declaration receipt from https://iscc.id/declaration/ISCC:MEIGLOCUAWAS4YAB/receipt"""
    return json.loads((DATA / "hub_receipt.json").read_text(encoding="utf-8"))


@pytest.fixture
def hub_did():
    # type: () -> dict
    """Real ISCC-HUB DID document from https://iscc.id/.well-known/did.json"""
    return json.loads((DATA / "hub_did.json").read_text(encoding="utf-8"))


@pytest.fixture
def web_keypair():
    # type: () -> KeyPair
    """Keypair with did:web controller whose key id is not the public key."""
    return key_generate(controller="did:web:example.com", key_id="key-1")


@pytest.fixture
def web_vc(web_keypair):
    # type: (KeyPair) -> dict
    """Credential signed with a did:web verificationMethod."""
    return sign_vc({"@context": ["https://www.w3.org/ns/credentials/v2"], "claim": "value"}, web_keypair)


def test_hub_receipt_verifies_with_hub_did(hub_receipt, hub_did):
    # type: (dict, dict) -> None
    """A real hub receipt verifies against the hub DID document."""
    result = verify_vc(hub_receipt, identity_doc=hub_did)
    assert result.signature_valid is True
    assert result.identity_verified is True
    assert result.message is None


def test_hub_receipt_without_identity_doc_keeps_did_key_error(hub_receipt):
    # type: (dict) -> None
    """Without identity_doc the error message keeps its did:key wording for backward compatibility."""
    result = verify_vc(hub_receipt, raise_on_error=False)
    assert result.signature_valid is False
    assert result.message.startswith("Invalid verificationMethod - must start with did:key:")
    with pytest.raises(VerificationError, match="Invalid verificationMethod - must start with did:key:"):
        verify_vc(hub_receipt)


def test_tampered_hub_receipt_fails(hub_receipt, hub_did):
    # type: (dict, dict) -> None
    """Changing the receipt content invalidates the signature."""
    hub_receipt["credentialSubject"]["declaration"]["seq"] = 220
    result = verify_vc(hub_receipt, raise_on_error=False, identity_doc=hub_did)
    assert result.signature_valid is False
    assert result.identity_verified is None
    with pytest.raises(VerificationError, match="Invalid signature"):
        verify_vc(hub_receipt, identity_doc=hub_did)


def test_sign_vc_did_web_roundtrip(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """Credentials signed with a controller verify against its controller document."""
    assert web_vc["proof"]["verificationMethod"] == "did:web:example.com#key-1"
    result = verify_vc(web_vc, identity_doc=web_keypair.controller_document)
    assert result.signature_valid is True
    assert result.identity_verified is True


@pytest.mark.parametrize("issuer", ["did:web:example.com", {"id": "did:web:example.com", "name": "Example"}])
def test_issuer_matching_identity_doc_verifies(web_keypair, issuer):
    # type: (KeyPair, str|dict) -> None
    """A credential naming the proof's controller as issuer (URL or object with id) is attributed to it."""
    vc = sign_vc({"issuer": issuer, "claim": "value"}, web_keypair)
    result = verify_vc(vc, identity_doc=web_keypair.controller_document)
    assert result.signature_valid is True
    assert result.identity_verified is True


@pytest.mark.parametrize(
    "issuer", ["did:web:victim.example", {"id": "did:web:victim.example"}, {"name": "Example"}, None, 5]
)
def test_issuer_other_than_identity_doc_rejected(web_keypair, issuer):
    # type: (KeyPair, object) -> None
    """A valid proof does not attribute a credential to an issuer that is not the proof's controller."""
    vc = sign_vc({"issuer": issuer, "claim": "value"}, web_keypair)
    result = verify_vc(vc, raise_on_error=False, identity_doc=web_keypair.controller_document)
    assert result.signature_valid is True
    assert result.identity_verified is False
    assert result.is_valid is False
    assert result.message.endswith("does not match identity document did:web:example.com")
    with pytest.raises(VerificationError, match="does not match identity document"):
        verify_vc(vc, identity_doc=web_keypair.controller_document)


def test_tampered_credential_with_other_issuer_fails_as_signature(web_keypair):
    # type: (KeyPair) -> None
    """A broken signature is reported as such and stays distinguishable from a failed attribution."""
    vc = sign_vc({"issuer": "did:web:victim.example", "claim": "value"}, web_keypair)
    vc["claim"] = "tampered"
    result = verify_vc(vc, raise_on_error=False, identity_doc=web_keypair.controller_document)
    assert result.signature_valid is False
    assert result.identity_verified is None
    assert result.message == "Invalid signature for payload"


def test_empty_identity_document_id_is_not_attributed():
    # type: () -> None
    """An empty id identifies no one, so a proof is not attributed to an identity document with an empty id."""
    keypair = key_generate()
    options = {
        "type": "DataIntegrityProof",
        "cryptosuite": "eddsa-jcs-2022",
        "verificationMethod": "#key-1",
        "proofPurpose": "assertionMethod",
    }
    vc = sign_vc({"claim": "value"}, keypair, options=options)
    method = {"id": "#key-1", "type": "Multikey", "controller": "", "publicKeyMultibase": keypair.public_key}
    doc = {"id": "", "verificationMethod": [method], "assertionMethod": ["#key-1"]}
    result = verify_vc(vc, raise_on_error=False, identity_doc=doc)
    assert result.signature_valid is False
    assert result.identity_verified is None
    assert result.message == "identity document id is empty"


def test_issuer_not_compared_without_identity_doc():
    # type: () -> None
    """Without identity_doc only the proof is verified, no identity is attributed and no issuer is checked."""
    vc = sign_vc({"issuer": "https://vc.example/issuers/5678", "claim": "value"}, key_generate())
    result = verify_vc(vc)
    assert result.signature_valid is True
    assert result.identity_verified is None


def test_proof_value_with_trailing_whitespace_rejected(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """A proofValue has one spelling, trailing whitespace is not part of base58-btc."""
    web_vc["proof"]["proofValue"] += "\n"
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=web_keypair.controller_document)
    assert result.signature_valid is False
    assert result.message == "Invalid base58 signature encoding"


def test_positional_raise_on_error_still_works(web_vc):
    # type: (dict) -> None
    """Existing positional calls verify_vc(doc, False) keep working."""
    result = verify_vc(web_vc, False)
    assert result.signature_valid is False


def test_identity_doc_with_different_key_fails(web_vc):
    # type: (dict) -> None
    """A document listing another key under the same verification method id fails signature checks."""
    impostor = key_generate(controller="did:web:example.com", key_id="key-1")
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=impostor.controller_document)
    assert result.signature_valid is False


def test_identity_doc_of_other_controller_fails(web_vc):
    # type: (dict) -> None
    """The verificationMethod must belong to the identity document."""
    other = key_generate(controller="did:web:other.example", key_id="key-1").controller_document
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=other)
    assert result.signature_valid is False
    assert "does not belong to identity document did:web:other.example" in result.message
    with pytest.raises(VerificationError, match="does not belong"):
        verify_vc(web_vc, identity_doc=other)


def test_key_not_in_assertion_method_fails(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """A published key that is not authorized for assertionMethod is rejected."""
    doc = web_keypair.controller_document
    doc["assertionMethod"] = []
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=doc)
    assert result.signature_valid is False
    assert "not authorized for assertionMethod" in result.message


def test_proof_purpose_cannot_select_authorizing_property(web_keypair):
    # type: (KeyPair) -> None
    """A proofPurpose naming another document property must not grant authorization."""
    doc = web_keypair.controller_document
    doc["assertionMethod"] = []
    vc = sign_vc({"claim": "value"}, web_keypair)
    vc["proof"]["proofPurpose"] = "verificationMethod"
    result = verify_vc(vc, raise_on_error=False, identity_doc=doc)
    assert result.signature_valid is False
    assert result.message == "Invalid proofPurpose - must be assertionMethod"


def test_authorized_reference_without_key_material_fails(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """An assertionMethod reference without a matching verification method has no key to use."""
    doc = web_keypair.controller_document
    doc["verificationMethod"] = []
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=doc)
    assert result.signature_valid is False
    assert "not found in identity document" in result.message


def test_invalid_key_in_identity_doc_fails(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """A malformed publicKeyMultibase in the identity document is reported."""
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["publicKeyMultibase"] = "zinvalid"
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=doc)
    assert result.signature_valid is False
    assert "Invalid public key in verificationMethod" in result.message


def test_missing_verification_method_with_identity_doc_fails(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """A proof without verificationMethod is rejected when identity_doc is given."""
    del web_vc["proof"]["verificationMethod"]
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=web_keypair.controller_document)
    assert result.signature_valid is False
    assert result.message == "Invalid verificationMethod - must be a URL with a fragment"


def test_relative_verification_method_ids(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """Relative ids like #key-1 in the identity document resolve against the document id."""
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["id"] = "#key-1"
    doc["assertionMethod"] = ["#key-1"]
    result = verify_vc(web_vc, identity_doc=doc)
    assert result.identity_verified is True


def test_embedded_assertion_method(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """A verification method embedded in assertionMethod provides the key."""
    doc = web_keypair.controller_document
    doc["assertionMethod"] = doc.pop("verificationMethod")
    result = verify_vc(web_vc, identity_doc=doc)
    assert result.identity_verified is True


def test_did_key_proof_with_identity_doc():
    # type: () -> None
    """did:key proofs verify against an identity document too and then report identity_verified."""
    keypair = key_generate()
    vc = sign_vc({"claim": "value"}, keypair)
    did = f"did:key:{keypair.public_key}"
    vm = {"id": f"{did}#{keypair.public_key}", "type": "Multikey", "controller": did}
    vm["publicKeyMultibase"] = keypair.public_key
    doc = {"id": did, "verificationMethod": [vm], "assertionMethod": [vm["id"]]}
    result = verify_vc(vc, identity_doc=doc)
    assert result.identity_verified is True
    assert verify_vc(vc).identity_verified is None


@pytest.mark.parametrize("prop,state", [("revoked", "revoked"), ("expires", "expired")])
def test_revoked_or_expired_method_rejected(web_keypair, web_vc, prop, state):
    # type: (KeyPair, dict, str, str) -> None
    """A verification method with a past revoked or expires timestamp must not be used (CID 1.1)."""
    doc = web_keypair.controller_document
    doc["verificationMethod"][0][prop] = "2000-01-01T00:00:00Z"
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=doc)
    assert result.signature_valid is False
    assert f"{state} at 2000-01-01T00:00:00Z" in result.message
    with pytest.raises(VerificationError, match=state):
        verify_vc(web_vc, identity_doc=doc)


def test_future_revocation_still_valid(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """A revocation scheduled in the future does not affect verification now."""
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["revoked"] = "2999-01-01T00:00:00Z"
    assert verify_vc(web_vc, identity_doc=doc).identity_verified is True


def test_invalid_expires_timestamp_fails_closed(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """An unparsable expires value rejects the method instead of ignoring it."""
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["expires"] = "soon"
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=doc)
    assert result.signature_valid is False
    assert "has an invalid expires timestamp" in result.message


def test_method_controller_must_match_document(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """CID 1.1 retrieval step 10: the method's controller must equal the document id."""
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["controller"] = "did:web:attacker.example"
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=doc)
    assert result.signature_valid is False
    assert "controller does not match identity document did:web:example.com" in result.message


def test_method_without_controller_is_not_conforming(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """A verification method lacking a required property is rejected as non-conforming."""
    doc = web_keypair.controller_document
    del doc["verificationMethod"][0]["controller"]
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=doc)
    assert result.signature_valid is False
    assert "is not a conforming verification method" in result.message


@pytest.mark.parametrize("vm_type", ["JsonWebKey", "Ed25519VerificationKey2020"])
def test_method_type_must_be_multikey(web_keypair, web_vc, vm_type):
    # type: (KeyPair, dict, str) -> None
    """The method type determines the key representation (CID 1.1): only a Multikey provides the key."""
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["type"] = vm_type
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=doc)
    assert result.signature_valid is False
    assert "must be a Multikey with publicKeyMultibase as its only key material" in result.message
    with pytest.raises(VerificationError, match="must be a Multikey"):
        verify_vc(web_vc, identity_doc=doc)


def test_method_with_second_key_representation_rejected(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """CID 1.1 prohibits expressing key material as both publicKeyJwk and publicKeyMultibase."""
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["publicKeyJwk"] = {"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=doc)
    assert result.signature_valid is False
    assert "must be a Multikey with publicKeyMultibase as its only key material" in result.message


def test_method_without_key_material_rejected(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """A Multikey method without publicKeyMultibase has no key to verify with."""
    doc = web_keypair.controller_document
    del doc["verificationMethod"][0]["publicKeyMultibase"]
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=doc)
    assert result.signature_valid is False
    assert "must be a Multikey with publicKeyMultibase as its only key material" in result.message


def test_reference_to_method_embedded_in_other_relationship(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """assertionMethod may reference a method embedded under another relationship (CID fragment resolution)."""
    doc = web_keypair.controller_document
    doc["authentication"] = doc.pop("verificationMethod")
    doc["service"] = [{"type": "LinkedDomains", "serviceEndpoint": "https://example.com"}]
    assert doc["assertionMethod"] == ["did:web:example.com#key-1"]
    assert verify_vc(web_vc, identity_doc=doc).identity_verified is True


def test_verification_method_without_fragment_rejected(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """A verificationMethod URL must carry a fragment that identifies the method."""
    web_vc["proof"]["verificationMethod"] = "did:web:example.com"
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=web_keypair.controller_document)
    assert result.signature_valid is False
    assert result.message == "Invalid verificationMethod - must be a URL with a fragment"


def test_malformed_relationship_entries_are_ignored(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """Entries that are neither URLs nor verification methods never match anything."""
    doc = web_keypair.controller_document
    doc["assertionMethod"] = [42, {"type": "Multikey"}, "did:web:example.com#key-1"]
    assert verify_vc(web_vc, identity_doc=doc).identity_verified is True
    doc["assertionMethod"] = [42, {"type": "Multikey"}]
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=doc)
    assert "is not authorized for assertionMethod" in result.message


def test_at_time_attributes_proof_made_before_revocation(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """A trusted earlier attribution time keeps proofs made before the key was revoked attributable."""
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["revoked"] = "2020-01-01T00:00:00Z"
    assert verify_vc(web_vc, identity_doc=doc, at_time="2019-12-31T23:59:59Z").identity_verified is True
    before = datetime(2019, 1, 1, tzinfo=timezone.utc)
    assert verify_vc(web_vc, identity_doc=doc, at_time=before).identity_verified is True
    result = verify_vc(web_vc, raise_on_error=False, identity_doc=doc, at_time="2020-01-01T00:00:00Z")
    assert result.signature_valid is False
    assert "revoked at 2020-01-01T00:00:00Z" in result.message


def test_at_time_naive_datetime_is_rejected(web_keypair, web_vc):
    # type: (KeyPair, dict) -> None
    """A naive at_time raises even with raise_on_error=False because it is a caller error."""
    doc = web_keypair.controller_document
    with pytest.raises(TypeError, match="timezone-aware"):
        verify_vc(web_vc, raise_on_error=False, identity_doc=doc, at_time=datetime(2020, 1, 1))

"""Tests for IEP-0019 conformance in verify_json and sign_json: format constraints, expected key, identity."""

from datetime import datetime, timezone

import jcs
import pytest

from iscc_crypto.keys import key_generate
from iscc_crypto.signing import SigType, sign_json, sign_raw
from iscc_crypto.verifying import VerificationError, verify_json

CONTROLLER = "did:web:example.com"


@pytest.fixture
def web_keypair():
    # type: () -> KeyPair
    """Keypair with did:web controller and key id."""
    return key_generate(controller=CONTROLLER, key_id="key-1")


def sign_manual(doc, members, keypair):
    # type: (dict, dict, KeyPair) -> dict
    """Sign a document with a hand-built signature object, bypassing the member rules of sign_json."""
    signed = {**doc, "signature": {"version": "ISCC-SIG v1.0", **members}}
    signed["signature"]["proof"] = sign_raw(jcs.canonicalize(signed), keypair)
    return signed


def test_expected_public_key_must_match_embedded_pubkey():
    # type: () -> None
    """A verifier expecting a specific key rejects a signature that embeds a different key."""
    signer, expected = key_generate(), key_generate()
    signed = sign_json({"hello": "world"}, signer, sigtype=SigType.SELF_VERIFYING)
    result = verify_json(signed, public_key=expected.public_key, raise_on_error=False)
    assert result.signature_valid is False
    assert result.message == "External public_key does not match signature pubkey"
    with pytest.raises(VerificationError, match="External public_key does not match signature pubkey"):
        verify_json(signed, public_key=expected.public_key)
    assert verify_json(signed, public_key=signer.public_key).signature_valid is True


def test_empty_expected_public_key_is_not_an_absent_expected_key():
    # type: () -> None
    """An expected key that is supplied has to be the key that verifies, also when it is empty."""
    signer = key_generate()
    signed = sign_json({"hello": "world"}, signer, sigtype=SigType.SELF_VERIFYING)
    result = verify_json(signed, public_key="", raise_on_error=False)
    assert result.signature_valid is False
    assert result.message == "External public_key does not match signature pubkey"
    proof_only = sign_json({"hello": "world"}, signer, sigtype=SigType.PROOF_ONLY)
    result = verify_json(proof_only, public_key="", raise_on_error=False)
    assert result.signature_valid is False
    assert result.message == "Invalid pubkey format: Invalid key format - must start with 'z'"


def test_keyid_without_controller_rejected(web_keypair):
    # type: (KeyPair) -> None
    """Constraint 4: keyid requires controller."""
    signed = sign_manual({"a": 1}, {"pubkey": web_keypair.public_key, "keyid": "key-1"}, web_keypair)
    result = verify_json(signed, raise_on_error=False)
    assert result.signature_valid is False
    assert result.message == "Signature has keyid but no controller"


def test_controller_without_pubkey_rejected_even_with_external_key(web_keypair):
    # type: (KeyPair) -> None
    """Constraint 3: controller requires pubkey, also when the key is supplied out of band."""
    signed = sign_manual({"a": 1}, {"controller": CONTROLLER}, web_keypair)
    result = verify_json(signed, public_key=web_keypair.public_key, raise_on_error=False)
    assert result.signature_valid is False
    assert result.message.startswith("Signature has controller but no pubkey")


def test_unknown_signature_members_rejected(web_keypair):
    # type: (KeyPair) -> None
    """Constraint 5: members other than those defined by IEP-0019 are rejected."""
    members = {"pubkey": web_keypair.public_key, "created": "2026-01-01T00:00:00Z"}
    signed = sign_manual({"a": 1}, members, web_keypair)
    result = verify_json(signed, raise_on_error=False)
    assert result.signature_valid is False
    assert result.message == "Invalid signature members: created"
    with pytest.raises(VerificationError, match="Invalid signature members: created"):
        verify_json(signed)


@pytest.mark.parametrize("signature", ["text", None, 5, ["proof"]])
def test_signature_must_be_an_object(signature):
    # type: (object) -> None
    """A signature that is not a JSON object is rejected like any other invalid signature."""
    result = verify_json({"a": 1, "signature": signature}, raise_on_error=False)
    assert result.signature_valid is False
    assert result.message == "Invalid signature - must be a JSON object"
    with pytest.raises(VerificationError, match="must be a JSON object"):
        verify_json({"a": 1, "signature": signature})


@pytest.mark.parametrize("value", [None, 5, ["x"], {"a": 1}])
@pytest.mark.parametrize("member", ["proof", "pubkey", "controller", "keyid"])
def test_signature_members_must_be_strings(web_keypair, member, value):
    # type: (KeyPair, str, object) -> None
    """Constraint 6: every member value is a string, null does not count as an absent member."""
    signed = sign_json({"a": 1}, web_keypair)
    signed["signature"][member] = value
    result = verify_json(signed, public_key=web_keypair.public_key, raise_on_error=False)
    assert result.signature_valid is False
    assert result.message == f"Signature members must be strings: {member}"


@pytest.mark.parametrize("members", [{"controller": None}, {"pubkey": None}, {"pubkey": None, "keyid": None}])
def test_null_members_signed_in_scope_rejected(web_keypair, members):
    # type: (KeyPair, dict) -> None
    """Null members cannot bypass constraints 1, 3 and 4, even if the signature covers them."""
    signed = sign_manual({"a": 1}, members, web_keypair)
    result = verify_json(signed, public_key=web_keypair.public_key, raise_on_error=False)
    assert result.signature_valid is False
    assert result.message.startswith("Signature members must be strings: ")


def test_empty_pubkey_rejected_even_with_external_key(web_keypair):
    # type: (KeyPair) -> None
    """Constraint 1: a pubkey that is present has to decode, an out-of-band key does not replace it."""
    signed = sign_manual({"a": 1}, {"pubkey": ""}, web_keypair)
    result = verify_json(signed, public_key=web_keypair.public_key, raise_on_error=False)
    assert result.signature_valid is False
    assert result.message == "External public_key does not match signature pubkey"
    result = verify_json(signed, raise_on_error=False)
    assert result.signature_valid is False
    assert result.message == "Invalid pubkey format: Invalid key format - must start with 'z'"


@pytest.mark.parametrize("suffix", ["\n", " ", "\t", "\u00a0"])
def test_pubkey_with_trailing_whitespace_rejected(web_keypair, suffix):
    # type: (KeyPair, str) -> None
    """Constraint 7: a pubkey has one spelling, trailing whitespace is not part of base58-btc."""
    signed = sign_manual({"a": 1}, {"pubkey": web_keypair.public_key + suffix}, web_keypair)
    result = verify_json(signed, raise_on_error=False)
    assert result.signature_valid is False
    assert result.message == "Invalid pubkey format: Invalid base58 encoding - trailing whitespace"


@pytest.mark.parametrize("suffix", ["\n", " ", "\t", "\u00a0"])
def test_proof_with_trailing_whitespace_rejected(web_keypair, suffix):
    # type: (KeyPair, str) -> None
    """Constraint 7: a proof has one spelling, a valid signature cannot be re-encoded by appending whitespace."""
    signed = sign_json({"a": 1}, web_keypair)
    assert verify_json(signed).signature_valid is True
    signed["signature"]["proof"] += suffix
    result = verify_json(signed, raise_on_error=False)
    assert result.signature_valid is False
    assert result.message == "Invalid base58 signature encoding"


def test_empty_keyid_is_not_an_absent_keyid(web_keypair):
    # type: (KeyPair) -> None
    """A keyid that is present has to match a verification method, also when it is empty."""
    members = {"controller": CONTROLLER, "pubkey": web_keypair.public_key, "keyid": ""}
    signed = sign_manual({"a": 1}, members, web_keypair)
    result = verify_json(signed, identity_doc=web_keypair.controller_document, raise_on_error=False)
    assert result.signature_valid is True
    assert result.identity_verified is False
    assert result.message == "Key not authorized by controller"


@pytest.mark.parametrize("method_id", [{}, {"id": ""}, {"id": None}, {"id": 5}])
def test_keyid_does_not_match_a_method_without_id(web_keypair, method_id):
    # type: (KeyPair, dict) -> None
    """A keyid names a verification method by its id, so a method without a usable id never matches."""
    members = {"controller": CONTROLLER, "pubkey": web_keypair.public_key, "keyid": ""}
    signed = sign_manual({"a": 1}, members, web_keypair)
    doc = web_keypair.controller_document
    method = doc["verificationMethod"][0]
    del method["id"]
    method.update(method_id)
    result = verify_json(signed, identity_doc=doc, raise_on_error=False)
    assert result.signature_valid is True
    assert result.identity_verified is False
    assert result.message == "Key not authorized by controller"


def test_empty_controller_is_not_an_absent_controller(web_keypair):
    # type: (KeyPair) -> None
    """A controller that is present is verified against the identity document, also when it is empty."""
    signed = sign_manual({"a": 1}, {"controller": "", "pubkey": web_keypair.public_key}, web_keypair)
    result = verify_json(signed, identity_doc=web_keypair.controller_document, raise_on_error=False)
    assert result.signature_valid is True
    assert result.identity_verified is False
    assert "does not match controller" in result.message
    assert verify_json(signed).identity_verified is None


def test_empty_controller_is_not_attributed_by_a_document_that_repeats_it(web_keypair):
    # type: (KeyPair) -> None
    """An empty controller identifies no one, so an identity document with an empty id does not attribute it."""
    signed = sign_manual({"a": 1}, {"controller": "", "pubkey": web_keypair.public_key}, web_keypair)
    method = {
        "id": "#key-1",
        "type": "Multikey",
        "controller": "",
        "publicKeyMultibase": web_keypair.public_key,
    }
    result = verify_json(signed, identity_doc={"id": "", "verificationMethod": [method]}, raise_on_error=False)
    assert result.signature_valid is True
    assert result.identity_verified is False
    assert result.message == "Identity verification failed: signature controller is empty"


def test_identity_doc_must_belong_to_controller(web_keypair):
    # type: (KeyPair) -> None
    """The identity document id must equal the signature controller."""
    signed = sign_json({"a": 1}, web_keypair)
    other = key_generate(controller="did:web:other.example", key_id="key-1").controller_document
    result = verify_json(signed, identity_doc=other, raise_on_error=False)
    assert result.signature_valid is True
    assert result.identity_verified is False
    assert (
        "identity document id did:web:other.example does not match controller did:web:example.com"
        in result.message
    )
    with pytest.raises(VerificationError, match="does not match controller"):
        verify_json(signed, identity_doc=other)


@pytest.mark.parametrize("prop,state", [("revoked", "revoked"), ("expires", "expired")])
def test_revoked_or_expired_key_not_authorized(web_keypair, prop, state):
    # type: (KeyPair, str, str) -> None
    """A matching verification method with a past revoked or expires timestamp is not authorized."""
    signed = sign_json({"a": 1}, web_keypair)
    doc = web_keypair.controller_document
    doc["verificationMethod"][0][prop] = "2000-01-01T00:00:00Z"
    result = verify_json(signed, identity_doc=doc, raise_on_error=False)
    assert result.signature_valid is True
    assert result.identity_verified is False
    assert f"{state} at 2000-01-01T00:00:00Z" in result.message


def test_future_revocation_still_authorized(web_keypair):
    # type: (KeyPair) -> None
    """A revocation scheduled in the future does not affect verification now."""
    signed = sign_json({"a": 1}, web_keypair)
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["revoked"] = "2999-01-01T00:00:00+00:00"
    assert verify_json(signed, identity_doc=doc).identity_verified is True


@pytest.mark.parametrize("value", ["yesterday", "2000-01-01T00:00:00", 20000101])
def test_invalid_revocation_timestamp_fails_closed(web_keypair, value):
    # type: (KeyPair, object) -> None
    """Unparsable or naive timestamps are treated as a failed identity check."""
    signed = sign_json({"a": 1}, web_keypair)
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["revoked"] = value
    result = verify_json(signed, identity_doc=doc, raise_on_error=False)
    assert result.identity_verified is False
    assert "has an invalid revoked timestamp" in result.message


def test_sign_json_auto_omits_keyid_without_controller():
    # type: () -> None
    """AUTO never emits keyid without controller (constraint 4)."""
    keypair = key_generate(key_id="key-1")
    signed = sign_json({"a": 1}, keypair)
    assert "keyid" not in signed["signature"]
    assert "controller" not in signed["signature"]
    assert verify_json(signed).signature_valid is True


def test_sign_json_auto_includes_keyid_with_controller(web_keypair):
    # type: (KeyPair) -> None
    """AUTO emits keyid together with controller."""
    signed = sign_json({"a": 1}, web_keypair)
    assert signed["signature"]["keyid"] == "key-1"
    assert signed["signature"]["controller"] == CONTROLLER
    assert verify_json(signed, identity_doc=web_keypair.controller_document).identity_verified is True


def test_key_listed_for_other_controller_not_authorized(web_keypair):
    # type: (KeyPair) -> None
    """A verification method controlled by another party does not authorize the signature."""
    signed = sign_json({"a": 1}, web_keypair)
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["controller"] = "did:web:other.example"
    result = verify_json(signed, identity_doc=doc, raise_on_error=False)
    assert result.signature_valid is True
    assert result.identity_verified is False
    assert result.message == "Key not authorized by controller"


@pytest.mark.parametrize("vm_type", ["JsonWebKey", "Ed25519VerificationKey2020", None])
def test_key_in_non_multikey_method_not_authorized(web_keypair, vm_type):
    # type: (KeyPair, str|None) -> None
    """Only a verification method of type Multikey authorizes its publicKeyMultibase."""
    signed = sign_json({"a": 1}, web_keypair)
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["type"] = vm_type
    result = verify_json(signed, identity_doc=doc, raise_on_error=False)
    assert result.signature_valid is True
    assert result.identity_verified is False
    assert result.message == "Key not authorized by controller"


def test_key_in_method_with_second_key_representation_not_authorized(web_keypair):
    # type: (KeyPair) -> None
    """A method expressing key material as both publicKeyJwk and publicKeyMultibase is not used (CID 1.1)."""
    signed = sign_json({"a": 1}, web_keypair)
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["publicKeyJwk"] = {"kty": "OKP", "crv": "Ed25519", "x": "AAAA"}
    result = verify_json(signed, identity_doc=doc, raise_on_error=False)
    assert result.identity_verified is False
    assert result.message == "Key not authorized by controller"


def test_multikey_method_authorizes_next_to_unsupported_method():
    # type: () -> None
    """Methods of other types are skipped, a Multikey method listing the key still authorizes it."""
    keypair = key_generate(controller=CONTROLLER)
    signed = sign_json({"a": 1}, keypair)
    assert "keyid" not in signed["signature"]
    doc = keypair.controller_document
    legacy = {
        **doc["verificationMethod"][0],
        "id": f"{CONTROLLER}#legacy",
        "type": "Ed25519VerificationKey2020",
    }
    doc["verificationMethod"].insert(0, legacy)
    assert verify_json(signed, identity_doc=doc).identity_verified is True
    doc["verificationMethod"].pop()
    assert verify_json(signed, identity_doc=doc, raise_on_error=False).identity_verified is False


@pytest.mark.parametrize("stale_first", [True, False])
@pytest.mark.parametrize(
    "stale", [{"expires": "2020-01-01T00:00:00Z"}, {"revoked": "2020-01-01T00:00:00Z"}, {"expires": "soon"}]
)
def test_valid_method_authorizes_key_in_any_order(stale, stale_first):
    # type: (dict, bool) -> None
    """One valid method listing the key authorizes it, wherever a stale method with the same key is listed."""
    keypair = key_generate(controller=CONTROLLER)
    signed = sign_json({"a": 1}, keypair)
    assert "keyid" not in signed["signature"]
    doc = keypair.controller_document
    valid = doc["verificationMethod"][0]
    old = {**valid, "id": f"{CONTROLLER}#old", **stale}
    doc["verificationMethod"] = [old, valid] if stale_first else [valid, old]
    result = verify_json(signed, identity_doc=doc)
    assert result.identity_verified is True
    assert result.message is None


def test_key_not_authorized_when_every_matching_method_is_stale():
    # type: () -> None
    """Without a valid method the first stale match is reported."""
    keypair = key_generate(controller=CONTROLLER)
    signed = sign_json({"a": 1}, keypair)
    doc = keypair.controller_document
    expired = {**doc["verificationMethod"][0], "expires": "2020-01-01T00:00:00Z"}
    revoked = {**expired, "id": f"{CONTROLLER}#old", "revoked": "2019-01-01T00:00:00Z"}
    doc["verificationMethod"] = [expired, revoked]
    result = verify_json(signed, identity_doc=doc, raise_on_error=False)
    assert result.signature_valid is True
    assert result.identity_verified is False
    assert f"{expired['id']} expired at 2020-01-01T00:00:00Z" in result.message
    with pytest.raises(VerificationError, match="expired at 2020-01-01T00:00:00Z"):
        verify_json(signed, identity_doc=doc)


def test_keyid_pins_the_method_even_if_another_lists_the_key(web_keypair):
    # type: (KeyPair) -> None
    """A signature naming a keyid is bound to that method: a valid method with another id does not help."""
    signed = sign_json({"a": 1}, web_keypair)
    assert signed["signature"]["keyid"] == "key-1"
    doc = web_keypair.controller_document
    named = doc["verificationMethod"][0]
    other = {**named, "id": f"{CONTROLLER}#key-2"}
    named["expires"] = "2020-01-01T00:00:00Z"
    for methods in ([named, other], [other, named]):
        doc["verificationMethod"] = methods
        result = verify_json(signed, identity_doc=doc, raise_on_error=False)
        assert result.identity_verified is False
        assert "#key-1 expired at 2020-01-01T00:00:00Z" in result.message


def test_at_time_attributes_signature_made_before_expiry(web_keypair):
    # type: (KeyPair) -> None
    """A trusted earlier attribution time keeps signatures made before the key expired attributable."""
    signed = sign_json({"a": 1}, web_keypair)
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["expires"] = "2020-01-01T00:00:00Z"
    before = datetime(2019, 6, 1, tzinfo=timezone.utc)
    assert verify_json(signed, identity_doc=doc, at_time=before).identity_verified is True
    assert verify_json(signed, identity_doc=doc, at_time="2019-06-01T00:00:00Z").identity_verified is True
    at_expiry = verify_json(signed, identity_doc=doc, at_time="2020-01-01T00:00:00Z", raise_on_error=False)
    assert at_expiry.identity_verified is False
    assert "expired at 2020-01-01T00:00:00Z" in at_expiry.message
    assert verify_json(signed, identity_doc=doc, raise_on_error=False).identity_verified is False


def test_at_time_must_be_timezone_aware(web_keypair):
    # type: (KeyPair) -> None
    """A naive datetime or an invalid string for at_time is a caller error and raises immediately."""
    signed = sign_json({"a": 1}, web_keypair)
    with pytest.raises(TypeError, match="timezone-aware"):
        verify_json(signed, identity_doc=web_keypair.controller_document, at_time=datetime(2020, 1, 1))
    with pytest.raises(ValueError):
        verify_json(signed, identity_doc=web_keypair.controller_document, at_time="not a time")

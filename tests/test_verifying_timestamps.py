"""Tests for XML Schema dateTimeStamp parsing of revoked, expires and at_time values."""

from datetime import datetime, timedelta, timezone

import pytest

from iscc_crypto.keys import key_generate
from iscc_crypto.signing import sign_json, sign_vc
from iscc_crypto.verifying import _parse_timestamp, verify_json, verify_vc

UTC = timezone.utc


@pytest.fixture
def web_keypair():
    # type: () -> KeyPair
    """Keypair with did:web controller and key id."""
    return key_generate(controller="did:web:example.com", key_id="key-1")


@pytest.mark.parametrize(
    "value,expected",
    [
        ("2030-01-01T00:00:00Z", datetime(2030, 1, 1, tzinfo=UTC)),
        ("2030-01-01T23:59:59-00:00", datetime(2030, 1, 1, 23, 59, 59, tzinfo=UTC)),
        ("2030-01-01T24:00:00Z", datetime(2030, 1, 2, tzinfo=UTC)),
        ("2030-01-01T24:00:00.000Z", datetime(2030, 1, 2, tzinfo=UTC)),
        ("2030-12-31T24:00:00+01:00", datetime(2030, 12, 31, 23, tzinfo=UTC)),
        ("2030-01-01T00:00:00.5Z", datetime(2030, 1, 1, 0, 0, 0, 500000, tzinfo=UTC)),
        ("2030-01-01T00:00:00.123Z", datetime(2030, 1, 1, 0, 0, 0, 123000, tzinfo=UTC)),
        ("2030-01-01T00:00:00.1234567Z", datetime(2030, 1, 1, 0, 0, 0, 123456, tzinfo=UTC)),
        ("2030-01-01T12:30:45+14:00", datetime(2029, 12, 31, 22, 30, 45, tzinfo=UTC)),
        ("2030-01-01T12:30:45-05:30", datetime(2030, 1, 1, 18, 0, 45, tzinfo=UTC)),
        ("0001-01-01T00:00:00Z", datetime(1, 1, 1, tzinfo=UTC)),
        ("9999-12-31T23:59:59Z", datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC)),
    ],
)
def test_parse_timestamp_accepts_datetimestamp_lexical_space(value, expected):
    # type: (str, datetime) -> None
    """Every lexical form of XML Schema dateTimeStamp parses to the same instant on all Python versions."""
    parsed = _parse_timestamp(value)
    assert parsed == expected
    assert parsed.tzinfo is not None


def test_parse_timestamp_keeps_the_stated_offset():
    # type: () -> None
    """The parsed datetime carries the timezone offset of the lexical form."""
    assert _parse_timestamp("2030-01-01T12:30:45-05:30").utcoffset() == timedelta(hours=-5, minutes=-30)
    assert _parse_timestamp("2030-01-01T12:30:45+14:00").utcoffset() == timedelta(hours=14)
    assert _parse_timestamp("2030-01-01T12:30:45Z").utcoffset() == timedelta(0)


@pytest.mark.parametrize(
    "value",
    [
        "2030-01-01 00:00:00Z",  # space instead of T
        "2030-01-01t00:00:00z",  # lowercase designators
        "2030-01-01T00:00Z",  # seconds missing
        "20300101T000000Z",  # basic format
        "2030-01-01T00:00:00",  # timezone missing
        "2030-01-01",  # date only
        "2030-01-01T24:00:01Z",  # hour 24 is end-of-day only
        "2030-01-01T24:00:00.5Z",  # end-of-day allows zero fractions only
        "2030-01-01T25:00:00Z",  # hour out of range
        "2030-01-01T00:00:60Z",  # leap second is not part of the datatype
        "2030-01-01T00:00:00.Z",  # empty fraction
        "2030-01-01T00:00:00+15:00",  # offset beyond 14:00
        "2030-01-01T00:00:00+14:30",  # offset beyond 14:00
        "2030-02-30T00:00:00Z",  # day does not exist
        "0000-01-01T00:00:00Z",  # year outside supported range
        "12030-01-01T00:00:00Z",  # year outside supported range
        "-2030-01-01T00:00:00Z",  # year outside supported range
        "9999-12-31T24:00:00Z",  # end-of-day beyond supported range
        "2030-01-01T00:00:00Z\n",  # trailing whitespace
        "２０３０-01-01T00:00:00Z",  # non-ASCII digits
        "yesterday",
        "",
    ],
)
def test_parse_timestamp_rejects_values_outside_the_datatype(value):
    # type: (str) -> None
    """Values that are not a valid dateTimeStamp raise ValueError."""
    with pytest.raises(ValueError):
        _parse_timestamp(value)


@pytest.mark.parametrize("value", [20300101, None, datetime(2030, 1, 1, tzinfo=UTC)])
def test_parse_timestamp_rejects_non_strings(value):
    # type: (object) -> None
    """Timestamps must be strings."""
    with pytest.raises(TypeError, match="timestamp must be a string"):
        _parse_timestamp(value)


def test_end_of_day_expiry_is_midnight_of_the_following_day(web_keypair):
    # type: (KeyPair) -> None
    """An expires value of 24:00:00 keeps the key valid until the day ends (verify_json)."""
    signed = sign_json({"a": 1}, web_keypair)
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["expires"] = "2020-01-01T24:00:00Z"
    assert verify_json(signed, identity_doc=doc, at_time="2020-01-01T23:59:59Z").identity_verified is True
    for at_time in ("2020-01-01T24:00:00Z", "2020-01-02T00:00:00Z"):
        result = verify_json(signed, identity_doc=doc, at_time=at_time, raise_on_error=False)
        assert result.identity_verified is False
        assert "expired at 2020-01-01T24:00:00Z" in result.message


@pytest.mark.parametrize(
    "revoked", ["2020-01-01T24:00:00Z", "2020-01-02T00:00:00.0000000Z", "2020-01-02T01:00:00.5+01:00"]
)
def test_valid_revocation_timestamp_forms_verify(web_keypair, revoked):
    # type: (KeyPair, str) -> None
    """End-of-day, long fractions and offsets in revoked are understood instead of failing closed (verify_vc)."""
    vc = sign_vc({"claim": "value"}, web_keypair)
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["revoked"] = revoked
    assert verify_vc(vc, identity_doc=doc, at_time="2020-01-01T23:59:59Z").identity_verified is True
    result = verify_vc(vc, raise_on_error=False, identity_doc=doc, at_time="2020-01-02T00:00:01Z")
    assert result.signature_valid is False
    assert f"revoked at {revoked}" in result.message


@pytest.mark.parametrize("expires", ["2999-01-01 00:00:00Z", "2999-01-01T00:00Z", "29990101T000000Z"])
def test_timestamp_outside_the_datatype_fails_closed(web_keypair, expires):
    # type: (KeyPair, str) -> None
    """Timestamp forms that are not a dateTimeStamp reject the method on every Python version."""
    signed = sign_json({"a": 1}, web_keypair)
    doc = web_keypair.controller_document
    doc["verificationMethod"][0]["expires"] = expires
    result = verify_json(signed, identity_doc=doc, raise_on_error=False)
    assert result.identity_verified is False
    assert "has an invalid expires timestamp" in result.message

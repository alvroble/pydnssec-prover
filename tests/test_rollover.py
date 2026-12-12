"""
RRSigs from keys that are not (yet) in the zone's DNSKEY set, as during a key rollover

Zones commonly publish signatures from a new key before publishing the key itself, and must do so
when rolling algorithms. dnssec-prover 0.6.11 skips such a signature instead of failing the
proof; before it, and in this port before the same fix, a correctly signed zone mid-rollover could
not be proven at all.

The proofs under tests/data/rollover are mattcorallo.com. mid algorithm rollover, rebuilt by
difftest/upstream_fixtures from the fixtures of dnssec-prover 0.6.11's
check_rrsig_from_unpublished_key_is_ignored unit test. The expected values in expected.json are
what dnssec-prover 0.6.11 answers for the same bytes.
"""

import json
import os
import random

import pytest

from pydnssec_prover.rr import DnsKey, RRSig, Txt, parse_rr_stream
from pydnssec_prover.validation import (NoDnsKeyFound, ValidationError, verify_byte_stream,
                                        verify_rr_stream, verify_rrsig)

DATA_DIR = os.path.join(os.path.dirname(__file__), "data", "rollover")

with open(os.path.join(DATA_DIR, "expected.json")) as _f:
    CASES = {c["case"]: c for c in json.load(_f)["cases"]}

ZONE = "mattcorallo.com."
PUBLISHED_KEY_TAG = 42032
UNPUBLISHED_KEY_TAG = 1476


def _proof(case: str) -> bytes:
    with open(os.path.join(DATA_DIR, CASES[case]["proof"]), "rb") as f:
        return f.read()


def _zone_parts():
    """The zone's DNSKEYs, its TXT records, and the two RRSigs over them, from the proof"""
    rrs = parse_rr_stream(_proof("both-signatures"))
    dnskeys = [rr for rr in rrs if isinstance(rr, DnsKey) and rr.name.name == ZONE]
    txts = [rr for rr in rrs if isinstance(rr, Txt)]
    sigs = {rr.key_tag: rr for rr in rrs if isinstance(rr, RRSig) and rr.type_covered == Txt.TYPE}
    return rrs, dnskeys, txts, sigs[PUBLISHED_KEY_TAG], sigs[UNPUBLISHED_KEY_TAG]


def _txt_contents(records):
    return sorted(rr.data.decode("utf-8") for rr in records if isinstance(rr, Txt))


def test_unpublished_key_signature_is_no_dnskey_found():
    """verify_rrsig tells "no key could have made this" apart from "this signature is bad"."""
    _, dnskeys, txts, published, unpublished = _zone_parts()

    assert dnskeys
    assert all(key.key_tag() != UNPUBLISHED_KEY_TAG for key in dnskeys)
    assert any(key.key_tag() == PUBLISHED_KEY_TAG for key in dnskeys)

    assert verify_rrsig(published, dnskeys, txts) is True

    with pytest.raises(NoDnsKeyFound) as excinfo:
        verify_rrsig(unpublished, dnskeys, txts)
    # Still an INVALID ValidationError, so a direct caller of verify_rrsig that does not handle it
    # separately keeps treating the signature as unverified
    assert isinstance(excinfo.value, ValidationError)
    assert excinfo.value.error_type == ValidationError.ErrorType.INVALID


@pytest.mark.parametrize("seed", range(8))
def test_signature_from_unpublished_key_is_skipped(seed):
    """With both signatures, as the zone serves them, the published key's signature verifies."""
    case = CASES["both-signatures"]
    rrs = parse_rr_stream(_proof("both-signatures"))
    # The upstream test shuffles too: the outcome must not depend on which RRSig comes first
    random.Random(seed).shuffle(rrs)

    verified = verify_rr_stream(rrs)

    assert _txt_contents(verified.verified_rrs) == case["records"]
    assert verified.valid_from == case["valid_from"]
    assert verified.expires == case["expires"]
    assert verified.max_cache_ttl == case["max_cache_ttl"]


def test_signature_from_unpublished_key_alone_authenticates_nothing():
    """Skipping a signature must never count as verifying what it covers."""
    case = CASES["unpublished-key-only"]
    assert not case["chain_valid"]

    with pytest.raises(ValidationError) as excinfo:
        verify_rr_stream(parse_rr_stream(_proof("unpublished-key-only")))
    assert excinfo.value.error_type == ValidationError.ErrorType.INVALID

    assert json.loads(verify_byte_stream(_proof("unpublished-key-only"), case["query_name"])) == {
        "error": "invalid"}


def test_bad_signature_from_published_key_still_fails_the_proof():
    """
    Only a signature with no key is skipped. One whose key is published but which does not verify
    still fails the whole proof, so the KeyTrap protection is unchanged by the rollover fix.
    """
    rrs, _, _, published, _ = _zone_parts()
    corrupted = bytearray(published.signature)
    corrupted[len(corrupted) // 2] ^= 0x01
    published.signature = bytes(corrupted)

    with pytest.raises(ValidationError) as excinfo:
        verify_rr_stream(rrs)
    assert not isinstance(excinfo.value, NoDnsKeyFound)
    assert excinfo.value.error_type == ValidationError.ErrorType.INVALID


def test_verify_byte_stream_answers_through_the_rollover():
    """The public API returns the TXT records of a zone mid-rollover, as dnssec-prover 0.6.11 does."""
    case = CASES["both-signatures"]
    result = json.loads(verify_byte_stream(_proof("both-signatures"), case["query_name"]))

    assert "error" not in result
    assert sorted(rr["contents"] for rr in result["verified_rrs"]) == case["records"]
    assert (result["valid_from"], result["expires"], result["max_cache_ttl"]) == (
        case["valid_from"], case["expires"], case["max_cache_ttl"])

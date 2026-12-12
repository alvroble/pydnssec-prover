"""
Test cases for the crypto module, ported from the Rust implementation

The expected verdicts are those of dnssec-prover 0.6.11's production build, measured by calling
its crypto module directly (built with --cfg dnssec_validate_bench, which only makes that module
public). Where that differs from what Wycheproof calls valid, the reference wins: see
REFERENCE_REJECTS_VALID.
"""

import hashlib
import os
import json
import sys
import pytest
from typing import Optional, Callable

from pydnssec_prover import verify_byte_stream

from pydnssec_prover.crypto.secp256r1 import validate_ecdsa as validate_256r1
from pydnssec_prover.crypto.secp384r1 import validate_ecdsa as validate_384r1
from pydnssec_prover.crypto.rsa import validate_rsa
from pydnssec_prover.crypto.hash import Hasher, HashResult


# Valid ECDSA signatures dnssec-prover rejects on purpose outside its own tests (its test build
# accepts them, which is why its Wycheproof test passes): a point at infinity in an intermediate
# step of its Shamir ladder (#295, #426, #427), or a result whose x coordinate is at least the
# group order (#350, #382). Either happens at random with probability around 2^-128, so only the
# key holder can produce one. See src/crypto/ec.rs.
REFERENCE_REJECTS_VALID = {
    ("ecdsa_secp256r1_sha256_test.json", 295),
    ("ecdsa_secp256r1_sha256_test.json", 350),
    ("ecdsa_secp384r1_sha256_test.json", 295),
    ("ecdsa_secp384r1_sha256_test.json", 350),
    ("ecdsa_secp384r1_sha256_test.json", 426),
    ("ecdsa_secp384r1_sha256_test.json", 427),
    ("ecdsa_secp384r1_sha384_test.json", 295),
    ("ecdsa_secp384r1_sha384_test.json", 382),
}


def open_file(name: str):
    """Open a test file, trying multiple possible locations"""
    possible_paths = [
        name,
        f"tests/{name}",
        f"python/tests/{name}",
        os.path.join(os.path.dirname(__file__), name),
        os.path.join(os.path.dirname(__file__), '..', 'tests', name),
    ]
    
    for path in possible_paths:
        try:
            with open(path, 'r') as f:
                return f.read()
        except FileNotFoundError:
            continue
    
    raise FileNotFoundError(f"Failed to find file {name}")


def decode_asn(sig: str, int_len: int) -> Optional[bytes]:
    """
    Decode ASN.1 encoded signature to raw bytes format.
    Note that some tests are specifically for the ASN parser, so we have to carefully
    reject invalid crap here.
    """
    if len(sig) < 12:
        return None
    
    # Check for SEQUENCE tag
    if sig[:2] != "30":
        return None
    
    # Get total length
    total_len = int(sig[2:4], 16)
    if total_len + 2 != len(sig) // 2:
        return None
    
    # Parse r
    if sig[4:6] != "02":
        return None
    
    r_len = int(sig[6:8], 16)
    if len(sig) < r_len * 2 + 8:
        return None
    if r_len == 0:
        return None
    
    r = bytes.fromhex(sig[8:r_len * 2 + 8])
    
    # Validate r length and padding
    if len(r) > int_len:
        # If the MSB is 1, an extra byte is required to avoid the sign flag
        if len(r) > int_len + 1:
            return None
        if r[0] != 0:
            return None
        if r[1] & 0b1000_0000 == 0:
            return None
    elif r[0] & 0b1000_0000 != 0:
        return None
    
    # Parse s
    if len(sig) < r_len * 2 + 12:
        return None
    if sig[r_len * 2 + 8:r_len * 2 + 10] != "02":
        return None
    
    s_len = int(sig[r_len * 2 + 10:r_len * 2 + 12], 16)
    if len(sig) != r_len * 2 + s_len * 2 + 12:
        return None
    if s_len == 0:
        return None
    
    s = bytes.fromhex(sig[r_len * 2 + 12:])
    
    # Validate s length and padding
    if len(s) > int_len:
        # If the MSB is 1, an extra byte is required to avoid the sign flag
        if len(s) > int_len + 1:
            return None
        if s[0] != 0:
            return None
        if s[1] & 0b1000_0000 == 0:
            return None
    elif s[0] & 0b1000_0000 != 0:
        return None
    
    # Convert to fixed-length format
    sig_bytes = bytearray(int_len * 2)
    
    # Place r at correct position
    r_start = int_len - min(len(r), int_len)
    r_source_start = max(0, len(r) - int_len)
    sig_bytes[r_start:int_len] = r[r_source_start:]
    
    # Place s at correct position
    s_start = int_len + int_len - min(len(s), int_len)
    s_source_start = max(0, len(s) - int_len)
    sig_bytes[s_start:int_len * 2] = s[s_source_start:]
    
    return bytes(sig_bytes)


def run_ecdsa_tests(test_data: dict, int_len: int, validate_fn: Callable, hash_fn: Callable,
                    file_name: str):
    """Helper function to run ECDSA validation using the provided test data"""
    for group_idx, group in enumerate(test_data["testGroups"]):
        pk_str = group["publicKey"]["uncompressed"]
        assert pk_str[:2] == "04"  # OpenSSL uncompressed encoding flag
        pk = bytes.fromhex(pk_str[2:])
        
        for test in group["tests"]:
            msg = bytes.fromhex(test["msg"])
            
            expected_result = test["result"]
            expected_valid = (expected_result == "valid"
                              and (file_name, test["tcId"]) not in REFERENCE_REJECTS_VALID)
            
            sig = decode_asn(test["sig"], int_len)
            if sig is None:
                assert not expected_valid, f"ASN decode failed but expected valid for test {test['tcId']}"
                continue
            
            hash_result = hash_fn(msg)
            result = validate_fn(pk, sig, hash_result.as_ref())
            
            assert result == expected_valid, (
                f"Test case group {group_idx}, test id {test['tcId']}, "
                f"comment '{test['comment']}' failed. "
                f"Expected {expected_valid}, got {result}"
            )


def run_rsa_tests(test_data: dict, pk_len: int, hash_fn: Callable):
    """Helper function to run RSA validation using the provided test data"""
    for group_idx, group in enumerate(test_data["testGroups"]):
        pk_str = group["publicKey"]["modulus"]
        assert pk_str[:2] == "00"  # No idea why this is here
        pk_modulus = bytes.fromhex(pk_str[2:])
        assert len(pk_modulus) == pk_len
        
        exp_vec = bytes.fromhex(group["publicKey"]["publicExponent"])
        if len(exp_vec) > 4:
            pytest.skip("Exponent too large")
        
        exp_bytes = bytearray(4)
        exp_bytes[4 - len(exp_vec):] = exp_vec
        exp = int.from_bytes(exp_bytes, byteorder='big')
        
        # Build DNS-encoded public key
        pk_dns_encoded = bytearray()
        pk_dns_encoded.append(4)  # Exponent length encoding
        pk_dns_encoded.extend(exp.to_bytes(4, byteorder='big'))
        pk_dns_encoded.extend(pk_modulus)
        
        for test in group["tests"]:
            msg = bytes.fromhex(test["msg"])
            
            result_str = test["result"]
            if result_str == "acceptable":
                continue  # Why bother testing if the tests don't care?
            
            expected_valid = result_str == "valid"
            
            sig = bytes.fromhex(test["sig"])
            hash_result = hash_fn(msg)
            
            result = validate_rsa(pk_dns_encoded, sig, hash_result.as_ref())
            
            assert result == expected_valid, (
                f"Failed test case group {group_idx}, test id {test['tcId']}, "
                f"comment '{test['comment']}'"
            )


# ECDSA test cases
def test_ecdsa_256r1():
    """Test ECDSA secp256r1 with SHA256"""
    content = open_file("ecdsa_secp256r1_sha256_test.json")
    test_data = json.loads(content)
    
    run_ecdsa_tests(test_data, 32, validate_256r1, lambda msg: (
        hasher := Hasher.sha256(),
        hasher.update(msg),
        hasher.finish()
    )[2], "ecdsa_secp256r1_sha256_test.json")


def test_ecdsa_384r1_sha256():
    """Test ECDSA secp384r1 with SHA256"""
    content = open_file("ecdsa_secp384r1_sha256_test.json")
    test_data = json.loads(content)
    
    run_ecdsa_tests(test_data, 48, validate_384r1, lambda msg: (
        hasher := Hasher.sha256(),
        hasher.update(msg),
        hasher.finish()
    )[2], "ecdsa_secp384r1_sha256_test.json")


def test_ecdsa_384r1_sha384():
    """Test ECDSA secp384r1 with SHA384"""
    content = open_file("ecdsa_secp384r1_sha384_test.json")
    test_data = json.loads(content)
    
    run_ecdsa_tests(test_data, 48, validate_384r1, lambda msg: (
        hasher := Hasher.sha384(),
        hasher.update(msg),
        hasher.finish()
    )[2], "ecdsa_secp384r1_sha384_test.json")


# RSA test cases
def test_rsa2048_sha256():
    """Test RSA-2048 with SHA256"""
    content = open_file("rsa_signature_2048_sha256_test.json")
    test_data = json.loads(content)
    
    run_rsa_tests(test_data, 256, lambda msg: (
        hasher := Hasher.sha256(),
        hasher.update(msg),
        hasher.finish()
    )[2])


def test_rsa2048_sha512():
    """Test RSA-2048 with SHA512"""
    content = open_file("rsa_signature_2048_sha512_test.json")
    test_data = json.loads(content)
    
    run_rsa_tests(test_data, 256, lambda msg: (
        hasher := Hasher.sha512(),
        hasher.update(msg),
        hasher.finish()
    )[2])


def test_rsa3072_sha256():
    """Test RSA-3072 with SHA256"""
    content = open_file("rsa_signature_3072_sha256_test.json")
    test_data = json.loads(content)
    
    run_rsa_tests(test_data, 384, lambda msg: (
        hasher := Hasher.sha256(),
        hasher.update(msg),
        hasher.finish()
    )[2])


def test_rsa3072_sha512():
    """Test RSA-3072 with SHA512"""
    content = open_file("rsa_signature_3072_sha512_test.json")
    test_data = json.loads(content)
    
    run_rsa_tests(test_data, 384, lambda msg: (
        hasher := Hasher.sha512(),
        hasher.update(msg),
        hasher.finish()
    )[2])


def test_rsa4096_sha256():
    """Test RSA-4096 with SHA256"""
    content = open_file("rsa_signature_4096_sha256_test.json")
    test_data = json.loads(content)
    
    run_rsa_tests(test_data, 512, lambda msg: (
        hasher := Hasher.sha256(),
        hasher.update(msg),
        hasher.finish()
    )[2])


def test_rsa4096_sha512():
    """Test RSA-4096 with SHA512"""
    content = open_file("rsa_signature_4096_sha512_test.json")
    test_data = json.loads(content)
    
    run_rsa_tests(test_data, 512, lambda msg: (
        hasher := Hasher.sha512(),
        hasher.update(msg),
        hasher.finish()
    )[2])


def test_reference_rejects_valid_list_is_exact():
    """Every listed exception is a Wycheproof-valid vector, so the list cannot rot"""
    for file_name, tc_id in REFERENCE_REJECTS_VALID:
        data = json.loads(open_file(file_name))
        results = [t["result"] for g in data["testGroups"] for t in g["tests"] if t["tcId"] == tc_id]
        assert results == ["valid"], (file_name, tc_id)


def _first_valid(file_name: str, int_len: int = 0):
    """Public key, signature and SHA-256 digest of the first valid vector in a Wycheproof file"""
    data = json.loads(open_file(file_name))
    group = data["testGroups"][0]
    test = next(t for t in group["tests"] if t["result"] == "valid")
    digest = hashlib.sha256(bytes.fromhex(test["msg"])).digest()
    if int_len:
        return bytes.fromhex(group["publicKey"]["uncompressed"])[1:], decode_asn(test["sig"], int_len), digest
    key = group["publicKey"]
    e = bytes.fromhex(key["publicExponent"]).lstrip(b"\0")
    pk = bytes([len(e)]) + e + bytes.fromhex(key["modulus"]).lstrip(b"\0")
    return pk, bytes.fromhex(test["sig"]), digest


P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551


# RSA boundaries. With e = 1 a "signature" is its own encoding, so any encoding can be tested
# against any modulus without a private key.

SHA256_PFX = bytes.fromhex("003031300d060960864801650304020105000420")


def _e1_key(modulus: int, modlen: int) -> bytes:
    return bytes([1, 1]) + modulus.to_bytes(modlen, "big")


def _pkcs1_encoding(digest: bytes, modlen: int) -> bytes:
    """0x0001 FF.. 0x00 DigestInfo digest: modlen bytes, or more when modlen is too short for it"""
    pad = max(0, modlen - 2 - len(SHA256_PFX) - len(digest))
    return b"\x00\x01" + b"\xff" * pad + SHA256_PFX + digest


@pytest.mark.parametrize("modlen", [54, 256])
def test_rsa_e1_control_case_verifies(modlen):
    """
    The construction itself is sound: an odd modulus accepts the exact encoding, down to 54 bytes,
    the shortest that holds all of it for SHA-256
    """
    digest = hashlib.sha256(b"x").digest()
    modulus = (1 << (modlen * 8 - 1)) | 1
    assert validate_rsa(_e1_key(modulus, modlen), _pkcs1_encoding(digest, modlen), digest)


@pytest.mark.parametrize("modlen", [33, 40, 53])
def test_rsa_modulus_shorter_than_the_encoding_is_rejected(modlen):
    """
    A modulus too short for the whole PKCS#1 encoding must not verify what is left of it

    Cutting the encoding to the modulus length drops the 0x0001 header and part of the DigestInfo.
    dnssec-prover compares the whole encoding and so rejects; this port once accepted.
    """
    digest = hashlib.sha256(b"x").digest()
    modulus = (1 << (modlen * 8 - 1)) | 1
    truncated = _pkcs1_encoding(digest, modlen)[-modlen:]
    assert not validate_rsa(_e1_key(modulus, modlen), truncated, digest)


def test_rsa_even_modulus_is_rejected():
    digest = hashlib.sha256(b"x").digest()
    modulus = (1 << 2047) | 2
    assert not validate_rsa(_e1_key(modulus, 256), _pkcs1_encoding(digest, 256)[-256:], digest)


def test_rsa_signature_with_a_leading_zero_byte_verifies():
    pk, sig, h = _first_valid("rsa_signature_2048_sha256_test.json")
    assert validate_rsa(pk, b"\0" + sig, h)


def test_rsa_signature_longer_than_512_bytes_is_rejected():
    """Even when only leading zeros make it longer, as dnssec-prover's U4096 parsing requires"""
    pk, sig, h = _first_valid("rsa_signature_2048_sha256_test.json")
    assert not validate_rsa(pk, b"\0" * (513 - len(sig)) + sig, h)


# ECDSA boundaries


def _p256_parts():
    pk, sig, h = _first_valid("ecdsa_secp256r1_sha256_test.json", 32)
    return pk, int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"), h


@pytest.mark.parametrize("which,value", [("r", 0), ("s", 0), ("r", P256_N), ("s", P256_N)])
def test_ecdsa_out_of_range_r_or_s_is_rejected(which, value):
    pk, r, s, h = _p256_parts()
    r, s = (value, s) if which == "r" else (r, value)
    assert not validate_256r1(pk, r.to_bytes(32, "big") + s.to_bytes(32, "big"), h)


def test_ecdsa_negated_s_verifies():
    """ECDSA is malleable in s, and dnssec-prover does not enforce low s, so neither do we"""
    pk, r, s, h = _p256_parts()
    assert validate_256r1(pk, r.to_bytes(32, "big") + (P256_N - s).to_bytes(32, "big"), h)


def test_ecdsa_hash_longer_than_the_curve_is_rejected():
    """dnssec-prover rejects such a hash rather than truncating it"""
    pk, r, s, h = _p256_parts()
    assert not validate_256r1(pk, r.to_bytes(32, "big") + s.to_bytes(32, "big"), h + b"\0")


# Robustness


def test_validation_works_from_a_deep_call_stack():
    """
    A valid proof stays valid however deep the caller's stack is

    The modular inverse used to recurse once per Euclid step, several hundred deep on P-384, and
    the RecursionError surfaced as an invalid signature.
    """
    path = os.path.join(os.path.dirname(__file__), "data", "rollover", "both-signatures.bin")
    with open(path, "rb") as f:
        proof = f.read()
    name = "matt.user._bitcoin-payment.mattcorallo.com."

    def depth():
        frame, n = sys._getframe(), 0
        while frame:
            frame, n = frame.f_back, n + 1
        return n

    headroom = 60  # what one validation needs above the caller, with room to spare
    target = sys.getrecursionlimit() - headroom

    def call_at(remaining):
        if remaining > 0:
            return call_at(remaining - 1)
        return json.loads(verify_byte_stream(proof, name))

    result = call_at(target - depth())
    assert "error" not in result, result


if __name__ == "__main__":
    # Run a quick test to verify basic functionality
    print("Running basic crypto tests...")
    
    # Test hash functionality
    hasher = Hasher.sha256()
    hasher.update(b"test message")
    result = hasher.finish()
    print(f"SHA256 hash length: {len(result.as_ref())}")
    
    print("Basic tests passed. Run with pytest for full test suite.") 
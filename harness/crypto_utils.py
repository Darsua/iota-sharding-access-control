"""Canonical BCS serialization, BLAKE2b-256 hashing, BLS12-381 minSig, and Ed25519 helpers."""

from __future__ import annotations

import hashlib
import struct

import nacl.signing
from py_ecc.bls.hash_to_curve import hash_to_G1
from py_ecc.bls.point_compression import compress_G1, compress_G2
from py_ecc.optimized_bls12_381 import G2, multiply

BLS_MIN_SIG_DST = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_"


def uleb128(n: int) -> bytes:
    """Encode a non-negative integer as unsigned LEB128."""
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def bcs_vec(data: bytes) -> bytes:
    """BCS-encode a variable-length byte vector or Move String."""
    return uleb128(len(data)) + data


def blake2b256(data: bytes) -> bytes:
    """Compute a 32-byte BLAKE2b-256 digest matching `iota::hash::blake2b256`."""
    return hashlib.blake2b(data, digest_size=32).digest()


def parse_object_id(object_id_hex: str) -> bytes:
    """Parse a 0x-prefixed 32-byte IOTA ObjectID into raw big-endian bytes."""
    clean = object_id_hex.removeprefix("0x").rjust(64, "0")
    raw = bytes.fromhex(clean)
    if len(raw) != 32:
        raise ValueError(f"Expected 32-byte ObjectID, got {len(raw)} bytes for {object_id_hex!r}")
    return raw


def encode_cross_shard_proof(
    *,
    source_shard_id: bytes,
    target_shard_id: bytes,
    policy_id_hex: str,
    issuer_did: str,
    subject_did: str,
    subject_pubkey: bytes,
    resource_id: str,
    state_version: int,
    proof_epoch: int,
    revoked: bool,
    nonce: bytes,
) -> bytes:
    """BCS-encode `access_control::cross_shard_verifier::CrossShardProof`."""
    return (
        bcs_vec(source_shard_id)
        + bcs_vec(target_shard_id)
        + parse_object_id(policy_id_hex)
        + bcs_vec(issuer_did.encode("utf-8"))
        + bcs_vec(subject_did.encode("utf-8"))
        + bcs_vec(subject_pubkey)
        + bcs_vec(resource_id.encode("utf-8"))
        + struct.pack("<QQ?", state_version, proof_epoch, revoked)
        + bcs_vec(nonce)
    )


def encode_holder_challenge(
    *,
    source_shard_id: bytes,
    target_shard_id: bytes,
    policy_id_hex: str,
    nonce: bytes,
    proof_epoch: int,
) -> bytes:
    """BCS-encode `access_control::cross_shard_verifier::HolderChallenge`."""
    return (
        bcs_vec(source_shard_id)
        + bcs_vec(target_shard_id)
        + parse_object_id(policy_id_hex)
        + bcs_vec(nonce)
        + struct.pack("<Q", proof_epoch)
    )


def encode_intra_shard_challenge(
    *,
    shard_id: bytes,
    policy_id_hex: str,
    cap_id_hex: str,
    usage_counter: int,
    epoch: int,
) -> bytes:
    """BCS-encode `access_control::policy::IntraShardChallenge`."""
    return (
        bcs_vec(shard_id)
        + parse_object_id(policy_id_hex)
        + parse_object_id(cap_id_hex)
        + struct.pack("<QQ", usage_counter, epoch)
    )


def sign_intra_shard_challenge(
    *,
    subject_ed_sk: nacl.signing.SigningKey,
    shard_id: bytes,
    policy_id_hex: str,
    cap_id_hex: str,
    usage_counter: int,
    epoch: int,
) -> bytes:
    """Sign the canonical BLAKE2b-256 `IntraShardChallenge` digest with Ed25519."""
    digest = blake2b256(
        encode_intra_shard_challenge(
            shard_id=shard_id,
            policy_id_hex=policy_id_hex,
            cap_id_hex=cap_id_hex,
            usage_counter=usage_counter,
            epoch=epoch,
        )
    )
    return subject_ed_sk.sign(digest).signature


def bls_pubkey_from_sk(sk_int: int) -> bytes:
    """Derive 96-byte compressed G2 public key for `iota::bls12381::bls12381_min_sig_verify`."""
    c1, c2 = compress_G2(multiply(G2, sk_int))
    return c1.to_bytes(48, "big") + c2.to_bytes(48, "big")


def bls_sign_min_sig(sk_int: int, msg: bytes) -> bytes:
    """Produce a 48-byte G1 BLS12-381 signature using the NUL minSig ciphersuite."""
    point = hash_to_G1(msg, BLS_MIN_SIG_DST, hashlib.sha256)
    return compress_G1(multiply(point, sk_int)).to_bytes(48, "big")


def ed25519_keypair(seed: bytes) -> tuple[nacl.signing.SigningKey, bytes]:
    """Return `(SigningKey, 32-byte verify key)` from a 32-byte seed."""
    sk = nacl.signing.SigningKey(seed)
    return sk, bytes(sk.verify_key)


def sign_cross_shard_proof(
    *,
    bls_committee_sk: int,
    subject_ed_sk: nacl.signing.SigningKey | None,
    source_shard_id: bytes,
    target_shard_id: bytes,
    policy_id_hex: str,
    issuer_did: str,
    subject_did: str,
    subject_pubkey: bytes,
    resource_id: str,
    state_version: int,
    proof_epoch: int,
    revoked: bool,
    nonce: bytes,
) -> tuple[bytes, bytes | None]:
    """Compute canonical BCS digests and return `(quorum_bls_sig, subject_ed25519_sig)`."""
    proof_digest = blake2b256(
        encode_cross_shard_proof(
            source_shard_id=source_shard_id,
            target_shard_id=target_shard_id,
            policy_id_hex=policy_id_hex,
            issuer_did=issuer_did,
            subject_did=subject_did,
            subject_pubkey=subject_pubkey,
            resource_id=resource_id,
            state_version=state_version,
            proof_epoch=proof_epoch,
            revoked=revoked,
            nonce=nonce,
        )
    )
    quorum_sig = bls_sign_min_sig(bls_committee_sk, proof_digest)

    ed_sig: bytes | None = None
    if subject_ed_sk is not None:
        challenge_digest = blake2b256(
            encode_holder_challenge(
                source_shard_id=source_shard_id,
                target_shard_id=target_shard_id,
                policy_id_hex=policy_id_hex,
                nonce=nonce,
                proof_epoch=proof_epoch,
            )
        )
        ed_sig = subject_ed_sk.sign(challenge_digest).signature

    return quorum_sig, ed_sig

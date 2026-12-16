#!/usr/bin/env python3
"""End-to-end relayer and verification smoke test for sharded IOTA Move access control."""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from crypto_utils import (
    bls_pubkey_from_sk,
    ed25519_keypair,
    sign_cross_shard_proof,
    sign_intra_shard_challenge,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MOVE_PKG_DIR = REPO_ROOT / "prototype" / "move" / "access_control"

SHARD_A_RPC = "http://127.0.0.1:19000"
SHARD_A_GRPC = "http://127.0.0.1:15051"
SHARD_A_FAUCET = "http://127.0.0.1:19123/v1/gas"
SHARD_B_RPC = "http://127.0.0.1:29000"
SHARD_B_GRPC = "http://127.0.0.1:25051"
SHARD_B_FAUCET = "http://127.0.0.1:29123/v1/gas"

SHARD_A_ID = b"shard-ftmd-if"
SHARD_B_ID = b"shard-lab-sister"
RESOURCE_ID = "door://lab-sister/01"
ISSUER_DID = "did:iota:shard-ftmd-if:admin"
SUBJECT_1_DID = "did:iota:shard-ftmd-if:13523061"
SUBJECT_2_DID = "did:iota:shard-ftmd-if:13523099"
ROLE_COORD = "Coordinator"
EPOCH_DURATION_MS = 60_000
GAS_BUDGET = "100000000"

# Deterministic committee BLS secret scalar and subject Ed25519 keys for reproducible tests.
SHARD_A_BLS_SK = 0x13523061ABCDEF01
SUBJECT_1_SEED = bytes.fromhex("11" * 32)
SUBJECT_2_SEED = bytes.fromhex("22" * 32)


def rpc_call(rpc_url: str, method: str, params: list[Any]) -> Any:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(
        rpc_url, data=payload, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    if "error" in body:
        raise RuntimeError(f"JSON-RPC {method} error: {body['error']}")
    return body["result"]


def wait_for_rpc(name: str, rpc_url: str, timeout_s: float = 60.0) -> int:
    deadline = time.monotonic() + timeout_s
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        try:
            seq = rpc_call(rpc_url, "iota_getLatestCheckpointSequenceNumber", [])
            return int(seq)
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            time.sleep(1.0)
    raise RuntimeError(f"Timed out waiting for {name} RPC at {rpc_url}: {last_err}")


def request_faucet(faucet_url: str, address: str, retries: int = 10) -> None:
    payload = json.dumps({"FixedAmountRequest": {"recipient": address}}).encode()
    last_err: Exception | None = None
    for _ in range(retries):
        req = urllib.request.Request(
            faucet_url, data=payload, headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status in (200, 201, 202):
                    return
        except urllib.error.HTTPError as exc:
            last_err = exc
            if exc.code in (500, 502, 503):
                time.sleep(1.0)
                continue
            raise RuntimeError(f"Faucet HTTP {exc.code}: {exc.read().decode()}") from exc
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            time.sleep(1.0)
    raise RuntimeError(f"Faucet request failed for {address} at {faucet_url}: {last_err}")


def hex_arg(data: bytes) -> str:
    return "0x" + data.hex() if data else "[]"


def run_iota(
    client_cfg: Path,
    args: list[str],
    *,
    env_alias: str | None = None,
    expect_ok: bool = True,
) -> tuple[int, dict[str, Any] | None, str]:
    cmd = ["iota", "client", "--client.config", str(client_cfg)]
    if env_alias:
        cmd += ["--client.env", env_alias]
    cmd += args + ["--json"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    raw = (proc.stdout or "").strip()
    parsed: dict[str, Any] | None = None
    if raw:
        # Some iota commands print logs before JSON; parse from the first '{' or '['.
        idx_obj = raw.find("{")
        idx_arr = raw.find("[")
        candidates = [i for i in (idx_obj, idx_arr) if i != -1]
        if candidates:
            try:
                parsed = json.loads(raw[min(candidates) :])
            except json.JSONDecodeError:
                parsed = None
    combined = f"{proc.stdout}\n{proc.stderr}".strip()
    if expect_ok and proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{combined}")
    return proc.returncode, parsed, combined


def setup_isolated_client(tmp_dir: Path) -> tuple[Path, dict[str, str]]:
    cfg_path = tmp_dir / "client.yaml"
    init_proc = subprocess.run(
        ["iota", "client", "--client.config", str(cfg_path), "envs"],
        input="localnet\n0\n",
        capture_output=True,
        text=True,
        check=False,
    )
    if init_proc.returncode != 0:
        raise RuntimeError(
            f"Failed initializing isolated client config:\n{init_proc.stdout}\n{init_proc.stderr}"
        )

    for alias, rpc, grpc, faucet in (
        ("shard-a", SHARD_A_RPC, SHARD_A_GRPC, SHARD_A_FAUCET),
        ("shard-b", SHARD_B_RPC, SHARD_B_GRPC, SHARD_B_FAUCET),
    ):
        run_iota(
            cfg_path,
            ["new-env", "--alias", alias, "--rpc", rpc, "--grpc", grpc, "--faucet", faucet],
        )

    addrs: dict[str, str] = {}
    for alias in ("admin", "subject1", "subject2"):
        _, data, raw = run_iota(
            cfg_path, ["new-address", "--key-scheme", "ed25519", "--alias", alias]
        )
        if not data or "address" not in data:
            raise RuntimeError(f"Failed creating address {alias}: {raw}")
        addrs[alias] = data["address"]

    run_iota(cfg_path, ["switch", "--env", "shard-a", "--address", addrs["admin"]])
    for faucet_url in (SHARD_A_FAUCET, SHARD_B_FAUCET):
        for addr in addrs.values():
            request_faucet(faucet_url, addr)
    time.sleep(1.5)
    return cfg_path, addrs


def copy_move_package(dst_dir: Path) -> Path:
    pkg_copy = dst_dir / "access_control"
    shutil.copytree(
        MOVE_PKG_DIR,
        pkg_copy,
        ignore=shutil.ignore_patterns("build", "Published.toml"),
    )
    return pkg_copy


def extract_published_package_id(res: dict[str, Any]) -> str:
    for ch in res.get("objectChanges", []):
        if ch.get("type") == "published":
            return ch["packageId"]
    raise RuntimeError(f"Missing published packageId in response: {json.dumps(res, indent=2)}")


def extract_created_by_suffix(res: dict[str, Any], suffix: str) -> str:
    for ch in res.get("objectChanges", []):
        if ch.get("type") == "created" and str(ch.get("objectType", "")).endswith(suffix):
            return ch["objectId"]
    raise RuntimeError(f"Missing created object ending with {suffix!r}")


def get_object_fields(rpc_url: str, object_id: str) -> dict[str, Any]:
    obj = rpc_call(rpc_url, "iota_getObject", [object_id, {"showContent": True}])
    return obj["data"]["content"]["fields"]


def call_move(
    cfg_path: Path,
    *,
    env_alias: str,
    sender: str,
    package_id: str,
    module: str,
    function: str,
    args: list[str],
    expect_success: bool = True,
) -> tuple[float, dict[str, Any] | None, str]:
    run_iota(cfg_path, ["switch", "--env", env_alias, "--address", sender])
    t0 = time.perf_counter()
    rc, res, raw = run_iota(
        cfg_path,
        [
            "call",
            "--package",
            package_id,
            "--module",
            module,
            "--function",
            function,
            "--args",
            *args,
            "--gas-budget",
            GAS_BUDGET,
        ],
        env_alias=env_alias,
        expect_ok=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    status = (res or {}).get("effects", {}).get("status", {}).get("status")
    if expect_success and (rc != 0 or status != "success"):
        raise RuntimeError(
            f"{env_alias}::{module}::{function} failed (rc={rc}, status={status}):\n{raw}"
        )
    return elapsed_ms, res, raw


def assert_abort_code(
    res: dict[str, Any] | None,
    raw: str,
    expected_code: int,
    label: str,
) -> None:
    effects_status = (res or {}).get("effects", {}).get("status", {})
    if effects_status.get("status") == "success":
        raise AssertionError(f"{label}: expected abort {expected_code}, but tx succeeded!")
    err_text = json.dumps(effects_status) + "\n" + raw
    # Match MoveAbort(..., 207) or abort code 207 in dry-run / execution errors.
    pattern = rf"(?:MoveAbort\([^)]*,\s*{expected_code}\)|abort code:\s*{expected_code}\b|error code\s+{expected_code}\b|,\s*{expected_code}\))"
    if not re.search(pattern, err_text):
        raise AssertionError(
            f"{label}: expected abort code {expected_code}, got:\n{err_text}"
        )


def container_data_bytes(container_name: str) -> int:
    proc = subprocess.run(
        ["docker", "exec", container_name, "du", "-sb", "/data"],
        capture_output=True,
        text=True,
        check=True,
    )
    return int(proc.stdout.split()[0])


def run_smoke_test() -> dict[str, Any]:
    seq_a = wait_for_rpc("shard-a", SHARD_A_RPC)
    seq_b = wait_for_rpc("shard-b", SHARD_B_RPC)

    bls_pk = bls_pubkey_from_sk(SHARD_A_BLS_SK)
    subj1_sk, subj1_pk = ed25519_keypair(SUBJECT_1_SEED)
    subj2_sk, subj2_pk = ed25519_keypair(SUBJECT_2_SEED)

    with tempfile.TemporaryDirectory(prefix="ta-smoke-") as tmp:
        tmp_path = Path(tmp)
        cfg_path, addrs = setup_isolated_client(tmp_path)
        pkg_dir = copy_move_package(tmp_path)

        # Publish Move package independently to shard-a and shard-b
        run_iota(cfg_path, ["switch", "--env", "shard-a", "--address", addrs["admin"]])
        _, pub_a, _ = run_iota(
            cfg_path,
            ["publish", str(pkg_dir), "--gas-budget", GAS_BUDGET],
            env_alias="shard-a",
        )
        pkg_a = extract_published_package_id(pub_a or {})

        run_iota(cfg_path, ["switch", "--env", "shard-b", "--address", addrs["admin"]])
        _, pub_b, _ = run_iota(
            cfg_path,
            ["publish", str(pkg_dir), "--gas-budget", GAS_BUDGET],
            env_alias="shard-b",
        )
        pkg_b = extract_published_package_id(pub_b or {})

        # Initialize Shard A (source) and Shard B (destination)
        _, init_a, _ = call_move(
            cfg_path,
            env_alias="shard-a",
            sender=addrs["admin"],
            package_id=pkg_a,
            module="policy",
            function="init_shard",
            args=[hex_arg(SHARD_A_ID), str(EPOCH_DURATION_MS), "0x6"],
        )
        cfg_a_id = extract_created_by_suffix(init_a or {}, "::policy::ShardConfig")
        admin_a_id = extract_created_by_suffix(init_a or {}, "::policy::ShardAdminCap")

        _, pol_res, _ = call_move(
            cfg_path,
            env_alias="shard-a",
            sender=addrs["admin"],
            package_id=pkg_a,
            module="policy",
            function="create_policy",
            args=[cfg_a_id, admin_a_id, RESOURCE_ID, ISSUER_DID, ROLE_COORD, "false"],
        )
        policy_a_id = extract_created_by_suffix(pol_res or {}, "::policy::AccessPolicy")

        _, cap_res, _ = call_move(
            cfg_path,
            env_alias="shard-a",
            sender=addrs["admin"],
            package_id=pkg_a,
            module="policy",
            function="issue_capability",
            args=[
                cfg_a_id,
                policy_a_id,
                admin_a_id,
                ISSUER_DID,
                SUBJECT_1_DID,
                hex_arg(subj1_pk),
                ROLE_COORD,
                "10",
                addrs["subject1"],
            ],
        )
        cap1_id = extract_created_by_suffix(cap_res or {}, "::capability::Capability")

        _, init_b, _ = call_move(
            cfg_path,
            env_alias="shard-b",
            sender=addrs["admin"],
            package_id=pkg_b,
            module="policy",
            function="init_shard",
            args=[hex_arg(SHARD_B_ID), str(EPOCH_DURATION_MS), "0x6"],
        )
        cfg_b_id = extract_created_by_suffix(init_b or {}, "::policy::ShardConfig")
        admin_b_id = extract_created_by_suffix(init_b or {}, "::policy::ShardAdminCap")

        _, ver_b, _ = call_move(
            cfg_path,
            env_alias="shard-b",
            sender=addrs["admin"],
            package_id=pkg_b,
            module="cross_shard_verifier",
            function="init_verifier",
            args=[cfg_b_id, admin_b_id],
        )
        reg_b_id = extract_created_by_suffix(
            ver_b or {}, "::cross_shard_verifier::CommitteeRegistry"
        )
        guard_b_id = extract_created_by_suffix(
            ver_b or {}, "::cross_shard_verifier::ReplayGuard"
        )

        call_move(
            cfg_path,
            env_alias="shard-b",
            sender=addrs["admin"],
            package_id=pkg_b,
            module="cross_shard_verifier",
            function="register_source_committee",
            args=[reg_b_id, admin_b_id, hex_arg(SHARD_A_ID), hex_arg(bls_pk)],
        )

        # Scenario 1: Intra-shard authorization on Shard A (canonical challenge + usage_counter anti-replay)
        intra_sig = sign_intra_shard_challenge(
            subject_ed_sk=subj1_sk,
            shard_id=SHARD_A_ID,
            policy_id_hex=policy_a_id,
            cap_id_hex=cap1_id,
            usage_counter=0,
            epoch=1,
        )
        intra_ms, intra_res, _ = call_move(
            cfg_path,
            env_alias="shard-a",
            sender=addrs["subject1"],
            package_id=pkg_a,
            module="policy",
            function="authorize_intra_shard",
            args=[cfg_a_id, policy_a_id, cap1_id, hex_arg(intra_sig)],
        )
        assert any(
            str(ev.get("type", "")).endswith("::policy::IntraShardAccessEvent")
            for ev in (intra_res or {}).get("events", [])
        ), "Missing IntraShardAccessEvent"

        # Replaying the counter=0 intra-shard signature must abort with 108 (EInvalidSubjectSignature)
        _, intra_rep_res, intra_rep_raw = call_move(
            cfg_path,
            env_alias="shard-a",
            sender=addrs["subject1"],
            package_id=pkg_a,
            module="policy",
            function="authorize_intra_shard",
            args=[cfg_a_id, policy_a_id, cap1_id, hex_arg(intra_sig)],
            expect_success=False,
        )
        assert_abort_code(intra_rep_res, intra_rep_raw, 108, "Intra-shard replay")

        # Query live state from Shard A via JSON-RPC to build CrossShardProof
        pol_fields = get_object_fields(SHARD_A_RPC, policy_a_id)
        cfg_fields = get_object_fields(SHARD_A_RPC, cfg_a_id)
        live_ver = int(pol_fields["state_version"])
        live_epoch = int(cfg_fields["current_epoch"])

        # Scenario 2: Valid cross-shard proof relay (Shard A -> Shard B)
        nonce_1 = b"live-nonce-001"
        bls_sig_1, ed_sig_1 = sign_cross_shard_proof(
            bls_committee_sk=SHARD_A_BLS_SK,
            subject_ed_sk=subj1_sk,
            source_shard_id=SHARD_A_ID,
            target_shard_id=SHARD_B_ID,
            policy_id_hex=policy_a_id,
            issuer_did=ISSUER_DID,
            subject_did=SUBJECT_1_DID,
            subject_pubkey=subj1_pk,
            resource_id=RESOURCE_ID,
            state_version=live_ver,
            proof_epoch=live_epoch,
            revoked=False,
            nonce=nonce_1,
        )
        assert ed_sig_1 is not None
        cross_ms, cross_res, _ = call_move(
            cfg_path,
            env_alias="shard-b",
            sender=addrs["subject1"],
            package_id=pkg_b,
            module="cross_shard_verifier",
            function="verify_and_authorize_entry",
            args=[
                cfg_b_id,
                reg_b_id,
                guard_b_id,
                hex_arg(SHARD_A_ID),
                hex_arg(SHARD_B_ID),
                policy_a_id,
                ISSUER_DID,
                SUBJECT_1_DID,
                hex_arg(subj1_pk),
                RESOURCE_ID,
                str(live_ver),
                str(live_epoch),
                hex_arg(nonce_1),
                hex_arg(bls_sig_1),
                hex_arg(ed_sig_1),
            ],
        )
        assert any(
            str(ev.get("type", "")).endswith("::cross_shard_verifier::CrossShardAccessEvent")
            for ev in (cross_res or {}).get("events", [])
        ), "Missing CrossShardAccessEvent"

        # Scenario 3: Replay attack rejection (abort 207)
        _, replay_res, replay_raw = call_move(
            cfg_path,
            env_alias="shard-b",
            sender=addrs["subject1"],
            package_id=pkg_b,
            module="cross_shard_verifier",
            function="verify_and_authorize_entry",
            args=[
                cfg_b_id,
                reg_b_id,
                guard_b_id,
                hex_arg(SHARD_A_ID),
                hex_arg(SHARD_B_ID),
                policy_a_id,
                ISSUER_DID,
                SUBJECT_1_DID,
                hex_arg(subj1_pk),
                RESOURCE_ID,
                str(live_ver),
                str(live_epoch),
                hex_arg(nonce_1),
                hex_arg(bls_sig_1),
                hex_arg(ed_sig_1),
            ],
            expect_success=False,
        )
        assert_abort_code(replay_res, replay_raw, 207, "Replay attack")

        # Scenario 4: Forged quorum signature rejection (abort 208)
        nonce_forge = b"live-nonce-forged"
        bls_sig_f, ed_sig_f = sign_cross_shard_proof(
            bls_committee_sk=SHARD_A_BLS_SK,
            subject_ed_sk=subj1_sk,
            source_shard_id=SHARD_A_ID,
            target_shard_id=SHARD_B_ID,
            policy_id_hex=policy_a_id,
            issuer_did=ISSUER_DID,
            subject_did=SUBJECT_1_DID,
            subject_pubkey=subj1_pk,
            resource_id=RESOURCE_ID,
            state_version=live_ver,
            proof_epoch=live_epoch,
            revoked=False,
            nonce=nonce_forge,
        )
        assert ed_sig_f is not None
        tampered_bls = bytearray(bls_sig_f)
        tampered_bls[0] ^= 0x01
        _, forge_res, forge_raw = call_move(
            cfg_path,
            env_alias="shard-b",
            sender=addrs["subject1"],
            package_id=pkg_b,
            module="cross_shard_verifier",
            function="verify_and_authorize_entry",
            args=[
                cfg_b_id,
                reg_b_id,
                guard_b_id,
                hex_arg(SHARD_A_ID),
                hex_arg(SHARD_B_ID),
                policy_a_id,
                ISSUER_DID,
                SUBJECT_1_DID,
                hex_arg(subj1_pk),
                RESOURCE_ID,
                str(live_ver),
                str(live_epoch),
                hex_arg(nonce_forge),
                hex_arg(bytes(tampered_bls)),
                hex_arg(ed_sig_f),
            ],
            expect_success=False,
        )
        assert_abort_code(forge_res, forge_raw, 208, "Forged quorum signature")

        # Scenario 5: Revoke subject1 on Shard A, relay to Shard B, verify causal rejection & subject2 isolation
        call_move(
            cfg_path,
            env_alias="shard-a",
            sender=addrs["admin"],
            package_id=pkg_a,
            module="policy",
            function="revoke_subject",
            args=[policy_a_id, admin_a_id, hex_arg(subj1_pk)],
        )
        rev_ver = int(get_object_fields(SHARD_A_RPC, policy_a_id)["state_version"])
        assert rev_ver == live_ver + 1

        nonce_rev = b"live-nonce-rev-2"
        bls_rev, _ = sign_cross_shard_proof(
            bls_committee_sk=SHARD_A_BLS_SK,
            subject_ed_sk=None,
            source_shard_id=SHARD_A_ID,
            target_shard_id=SHARD_B_ID,
            policy_id_hex=policy_a_id,
            issuer_did=ISSUER_DID,
            subject_did=SUBJECT_1_DID,
            subject_pubkey=subj1_pk,
            resource_id=RESOURCE_ID,
            state_version=rev_ver,
            proof_epoch=live_epoch,
            revoked=True,
            nonce=nonce_rev,
        )
        call_move(
            cfg_path,
            env_alias="shard-b",
            sender=addrs["admin"],
            package_id=pkg_b,
            module="cross_shard_verifier",
            function="sync_revocation_proof_entry",
            args=[
                cfg_b_id,
                reg_b_id,
                guard_b_id,
                hex_arg(SHARD_A_ID),
                hex_arg(SHARD_B_ID),
                policy_a_id,
                ISSUER_DID,
                SUBJECT_1_DID,
                hex_arg(subj1_pk),
                RESOURCE_ID,
                str(rev_ver),
                str(live_epoch),
                hex_arg(nonce_rev),
                hex_arg(bls_rev),
            ],
        )

        # Duplicate revocation replay must abort with 215 (EStaleRevocationProof)
        _, dup_rev_res, dup_rev_raw = call_move(
            cfg_path,
            env_alias="shard-b",
            sender=addrs["admin"],
            package_id=pkg_b,
            module="cross_shard_verifier",
            function="sync_revocation_proof_entry",
            args=[
                cfg_b_id,
                reg_b_id,
                guard_b_id,
                hex_arg(SHARD_A_ID),
                hex_arg(SHARD_B_ID),
                policy_a_id,
                ISSUER_DID,
                SUBJECT_1_DID,
                hex_arg(subj1_pk),
                RESOURCE_ID,
                str(rev_ver),
                str(live_epoch),
                hex_arg(nonce_rev),
                hex_arg(bls_rev),
            ],
            expect_success=False,
        )
        assert_abort_code(dup_rev_res, dup_rev_raw, 215, "Duplicate revocation replay")

        # Stale state_version=1 proof for revoked subject1 must abort with 211 (ECausalRevokedSubject)
        nonce_stale = b"live-nonce-stale-subj1"
        bls_stale, ed_stale = sign_cross_shard_proof(
            bls_committee_sk=SHARD_A_BLS_SK,
            subject_ed_sk=subj1_sk,
            source_shard_id=SHARD_A_ID,
            target_shard_id=SHARD_B_ID,
            policy_id_hex=policy_a_id,
            issuer_did=ISSUER_DID,
            subject_did=SUBJECT_1_DID,
            subject_pubkey=subj1_pk,
            resource_id=RESOURCE_ID,
            state_version=live_ver,
            proof_epoch=live_epoch,
            revoked=False,
            nonce=nonce_stale,
        )
        assert ed_stale is not None
        _, stale_res, stale_raw = call_move(
            cfg_path,
            env_alias="shard-b",
            sender=addrs["subject1"],
            package_id=pkg_b,
            module="cross_shard_verifier",
            function="verify_and_authorize_entry",
            args=[
                cfg_b_id,
                reg_b_id,
                guard_b_id,
                hex_arg(SHARD_A_ID),
                hex_arg(SHARD_B_ID),
                policy_a_id,
                ISSUER_DID,
                SUBJECT_1_DID,
                hex_arg(subj1_pk),
                RESOURCE_ID,
                str(live_ver),
                str(live_epoch),
                hex_arg(nonce_stale),
                hex_arg(bls_stale),
                hex_arg(ed_stale),
            ],
            expect_success=False,
        )
        assert_abort_code(stale_res, stale_raw, 211, "Revoked subject stale proof")

        # Unrevoked subject2 on the same policy at state_version=1 must still succeed
        nonce_s2 = b"live-nonce-subj2"
        bls_s2, ed_s2 = sign_cross_shard_proof(
            bls_committee_sk=SHARD_A_BLS_SK,
            subject_ed_sk=subj2_sk,
            source_shard_id=SHARD_A_ID,
            target_shard_id=SHARD_B_ID,
            policy_id_hex=policy_a_id,
            issuer_did=ISSUER_DID,
            subject_did=SUBJECT_2_DID,
            subject_pubkey=subj2_pk,
            resource_id=RESOURCE_ID,
            state_version=live_ver,
            proof_epoch=live_epoch,
            revoked=False,
            nonce=nonce_s2,
        )
        assert ed_s2 is not None
        subj2_ms, _, _ = call_move(
            cfg_path,
            env_alias="shard-b",
            sender=addrs["subject2"],
            package_id=pkg_b,
            module="cross_shard_verifier",
            function="verify_and_authorize_entry",
            args=[
                cfg_b_id,
                reg_b_id,
                guard_b_id,
                hex_arg(SHARD_A_ID),
                hex_arg(SHARD_B_ID),
                policy_a_id,
                ISSUER_DID,
                SUBJECT_2_DID,
                hex_arg(subj2_pk),
                RESOURCE_ID,
                str(live_ver),
                str(live_epoch),
                hex_arg(nonce_s2),
                hex_arg(bls_s2),
                hex_arg(ed_s2),
            ],
        )

    return {
        "checkpoints_at_start": {"shard_a": seq_a, "shard_b": seq_b},
        "packages": {"shard_a": pkg_a, "shard_b": pkg_b},
        "scenarios": {
            "1_intra_shard_auth": {
                "status": "PASS",
                "latency_ms": round(intra_ms, 1),
                "replay_abort_code": 108,
            },
            "2_cross_shard_relay": {"status": "PASS", "latency_ms": round(cross_ms, 1)},
            "3_replay_rejected": {"status": "PASS", "abort_code": 207},
            "4_forged_quorum_rejected": {"status": "PASS", "abort_code": 208},
            "5_revocation_causal_isolation": {
                "status": "PASS",
                "duplicate_revocation_abort_code": 215,
                "revoked_subject_abort_code": 211,
                "other_subject_latency_ms": round(subj2_ms, 1),
            },
        },
        "storage_footprint_bytes": {
            "ta-shard-a": container_data_bytes("ta-shard-a"),
            "ta-shard-b": container_data_bytes("ta-shard-b"),
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 2-shard IOTA Move end-to-end smoke test.")
    parser.add_argument("--json", action="store_true", help="Print JSON summary output.")
    args = parser.parse_args()

    report = run_smoke_test()
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("=== 2-Shard IOTA Move Smoke Test PASSED ===")
        print(f"Packages: shard-a={report['packages']['shard_a']}, shard-b={report['packages']['shard_b']}")
        for name, info in report["scenarios"].items():
            print(f"  [PASS] {name}: {info}")
        print(f"Storage footprint (/data): {report['storage_footprint_bytes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

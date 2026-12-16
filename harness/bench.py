#!/usr/bin/env python3
"""Concurrent JSON-RPC benchmark harness for monolithic vs. sharded IOTA Move access control."""

from __future__ import annotations

import argparse
import base64
import http.client
import json
import math
import random
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import nacl.signing

from crypto_utils import (
    blake2b256,
    bls_pubkey_from_sk,
    ed25519_keypair,
    sign_cross_shard_proof,
    sign_intra_shard_challenge,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
MOVE_PKG_DIR = REPO_ROOT / "prototype" / "move" / "access_control"

EPOCH_DURATION_MS = 600_000
GAS_BUDGET = "50000000"
PUBLISH_GAS_BUDGET = "200000000"
ISSUER_DID = "did:iota:stei:admin"
ROLE_COORD = "Coordinator"


@dataclass(frozen=True)
class ShardEndpoint:
    name: str
    container: str
    shard_id: bytes
    rpc_url: str
    grpc_url: str
    faucet_url: str
    bls_sk: int


SHARD_ENDPOINTS: list[ShardEndpoint] = [
    ShardEndpoint(
        name="shard-a",
        container="ta-shard-a",
        shard_id=b"shard-ftmd-if",
        rpc_url="http://127.0.0.1:19000",
        grpc_url="http://127.0.0.1:15051",
        faucet_url="http://127.0.0.1:19123/v1/gas",
        bls_sk=0x13523061ABCDEF01,
    ),
    ShardEndpoint(
        name="shard-b",
        container="ta-shard-b",
        shard_id=b"shard-lab-sister",
        rpc_url="http://127.0.0.1:29000",
        grpc_url="http://127.0.0.1:25051",
        faucet_url="http://127.0.0.1:29123/v1/gas",
        bls_sk=0x13523061ABCDEF02,
    ),
    ShardEndpoint(
        name="shard-c",
        container="ta-shard-c",
        shard_id=b"shard-stei-ee",
        rpc_url="http://127.0.0.1:49000",
        grpc_url="http://127.0.0.1:45051",
        faucet_url="http://127.0.0.1:49123/v1/gas",
        bls_sk=0x13523061ABCDEF03,
    ),
]

MONOLITHIC_ENDPOINT = ShardEndpoint(
    name="monolithic",
    container="ta-monolithic",
    shard_id=b"shard-campus-mono",
    rpc_url="http://127.0.0.1:39000",
    grpc_url="http://127.0.0.1:35051",
    faucet_url="http://127.0.0.1:39123/v1/gas",
    bls_sk=0x13523061ABCDEF99,
)


class KeepAliveRpc:
    """Thread-owned persistent HTTP/1.1 JSON-RPC client (zero external deps)."""

    def __init__(self, rpc_url: str, timeout: float = 30.0) -> None:
        parsed = urllib.parse.urlparse(rpc_url)
        self.host = parsed.hostname or "127.0.0.1"
        self.port = parsed.port or 80
        self.path = parsed.path or "/"
        self.timeout = timeout
        self._conn: http.client.HTTPConnection | None = None
        self._req_id = 0

    def _connect(self) -> http.client.HTTPConnection:
        if self._conn is None:
            self._conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

    def call(self, method: str, params: list[Any]) -> Any:
        self._req_id += 1
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": self._req_id, "method": method, "params": params}
        ).encode("utf-8")
        headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
        last_exc: Exception | None = None
        for _ in range(2):
            conn = self._connect()
            try:
                conn.request("POST", self.path, body=payload, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
                if resp.status != 200:
                    raise RuntimeError(f"HTTP {resp.status} for {method}: {raw.decode('utf-8', 'replace')}")
                body = json.loads(raw)
                if "error" in body:
                    raise RuntimeError(f"JSON-RPC {method} error: {body['error']}")
                return body["result"]
            except (http.client.HTTPException, OSError) as exc:
                last_exc = exc
                self.close()
        raise RuntimeError(f"JSON-RPC {method} failed after reconnect: {last_exc}")


@dataclass
class Keypair:
    sk: nacl.signing.SigningKey
    pk: bytes
    address: str


def make_keypair(seed: bytes) -> Keypair:
    sk, pk = ed25519_keypair(seed)
    # IOTA Rebased (v1.36.2) derives Ed25519 addresses as BLAKE2b-256(pk).
    addr = "0x" + blake2b256(pk).hex()
    return Keypair(sk=sk, pk=pk, address=addr)


def request_faucet(faucet_url: str, address: str, retries: int = 12) -> None:
    parsed = urllib.parse.urlparse(faucet_url)
    payload = json.dumps({"FixedAmountRequest": {"recipient": address}}).encode("utf-8")
    last_err: Exception | None = None
    for _ in range(retries):
        conn = http.client.HTTPConnection(parsed.hostname or "127.0.0.1", parsed.port or 80, timeout=15)
        try:
            conn.request("POST", parsed.path or "/v1/gas", body=payload, headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            body = resp.read()
            if resp.status in (200, 201, 202):
                return
            if resp.status in (429, 500, 502, 503):
                last_err = RuntimeError(f"HTTP {resp.status}: {body.decode('utf-8', 'replace')}")
                time.sleep(0.5)
                continue
            raise RuntimeError(f"Faucet HTTP {resp.status}: {body.decode('utf-8', 'replace')}")
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            time.sleep(0.5)
        finally:
            conn.close()
    raise RuntimeError(f"Faucet failed for {address} at {faucet_url}: {last_err}")


def wait_for_coins(rpc: KeepAliveRpc, address: str, timeout_s: float = 20.0) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        res = rpc.call("iotax_getCoins", [address])
        if res.get("data"):
            return res["data"]
        time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for faucet coins on {address}")


def sign_tx_bytes(kp: Keypair, tx_bytes_b64: str) -> str:
    tx_bytes = base64.b64decode(tx_bytes_b64)
    digest = blake2b256(b"\x00\x00\x00" + tx_bytes)
    sig = kp.sk.sign(digest).signature
    return base64.b64encode(b"\x00" + sig + kp.pk).decode("ascii")


def execute_move_call(
    rpc: KeepAliveRpc,
    kp: Keypair,
    package_id: str,
    module: str,
    function: str,
    args: list[Any],
    *,
    gas_budget: str = GAS_BUDGET,
    show_changes: bool = False,
) -> tuple[float, float, dict[str, Any]]:
    t0 = time.perf_counter()
    tx_obj = rpc.call(
        "unsafe_moveCall",
        [kp.address, package_id, module, function, [], args, None, gas_budget],
    )
    t1 = time.perf_counter()
    tx_bytes_b64 = tx_obj["txBytes"]
    sig_b64 = sign_tx_bytes(kp, tx_bytes_b64)
    options: dict[str, bool] = {"showEffects": True}
    if show_changes:
        options["showObjectChanges"] = True
    res = rpc.call(
        "iota_executeTransactionBlock",
        [tx_bytes_b64, [sig_b64], options, "WaitForLocalExecution"],
    )
    t2 = time.perf_counter()
    status = res.get("effects", {}).get("status", {}).get("status")
    if status != "success":
        raise RuntimeError(
            f"{module}::{function} failed on {rpc.host}:{rpc.port}: {res.get('effects', {}).get('status')}"
        )
    build_ms = (t1 - t0) * 1000.0
    exec_ms = (t2 - t1) * 1000.0
    return build_ms, exec_ms, res


def extract_created_by_suffix(res: dict[str, Any], suffix: str) -> str:
    for ch in res.get("objectChanges", []):
        if ch.get("type") == "created" and str(ch.get("objectType", "")).endswith(suffix):
            return ch["objectId"]
    raise RuntimeError(f"Missing created object ending with {suffix!r}")


def publish_package(endpoint: ShardEndpoint) -> str:
    """Publish the Move package once using an isolated temp `iota client` config."""
    with tempfile.TemporaryDirectory(prefix=f"ta-pub-{endpoint.name}-") as tmp:
        tmp_path = Path(tmp)
        cfg_path = tmp_path / "client.yaml"
        pkg_copy = tmp_path / "access_control"
        shutil.copytree(
            MOVE_PKG_DIR,
            pkg_copy,
            ignore=shutil.ignore_patterns("build", "Published.toml"),
        )
        init_proc = subprocess.run(
            ["iota", "client", "--client.config", str(cfg_path), "envs"],
            input="localnet\n0\n",
            capture_output=True,
            text=True,
            check=False,
        )
        if init_proc.returncode != 0:
            raise RuntimeError(f"iota client init failed: {init_proc.stdout}\n{init_proc.stderr}")

        def cli(args: list[str]) -> dict[str, Any] | None:
            cmd = ["iota", "client", "--client.config", str(cfg_path), *args, "--json"]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise RuntimeError(f"CLI failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stdout}\n{proc.stderr}")
            raw = proc.stdout.strip()
            idx = min((i for i in (raw.find("{"), raw.find("[")) if i != -1), default=-1)
            return json.loads(raw[idx:]) if idx != -1 else None

        cli(
            [
                "new-env",
                "--alias",
                endpoint.name,
                "--rpc",
                endpoint.rpc_url,
                "--grpc",
                endpoint.grpc_url,
                "--faucet",
                endpoint.faucet_url,
            ]
        )
        addr_res = cli(["new-address", "--key-scheme", "ed25519", "--alias", "pub"])
        assert addr_res and "address" in addr_res
        pub_addr = addr_res["address"]
        cli(["switch", "--env", endpoint.name, "--address", pub_addr])
        request_faucet(endpoint.faucet_url, pub_addr)
        rpc = KeepAliveRpc(endpoint.rpc_url)
        try:
            wait_for_coins(rpc, pub_addr)
        finally:
            rpc.close()
        pub_res = cli(["publish", str(pkg_copy), "--gas-budget", PUBLISH_GAS_BUDGET])
        assert pub_res
        for ch in pub_res.get("objectChanges", []):
            if ch.get("type") == "published":
                return ch["packageId"]
        raise RuntimeError(f"No published packageId returned for {endpoint.name}")


def container_data_bytes(container_name: str) -> int:
    proc = subprocess.run(
        ["docker", "exec", container_name, "du", "-sb", "/data"],
        capture_output=True,
        text=True,
        check=True,
    )
    return int(proc.stdout.split()[0])


@dataclass
class DeployedShard:
    endpoint: ShardEndpoint
    package_id: str
    admin_kp: Keypair
    config_id: str
    admin_cap_id: str
    policy_id: str
    issuer_did: str
    resource_id: str
    registry_id: str
    guard_id: str
    bls_pk: bytes
    epoch: int
    state_version: int


@dataclass
class WorkerState:
    worker_idx: int
    home_shard_idx: int
    kp: Keypair
    cap_id: str
    subject_did: str
    usage_counter: int = 0


@dataclass
class PreparedTx:
    kind: str  # "intra" | "cross"
    target_shard_idx: int
    module: str
    function: str
    args: list[Any]


def deploy_cluster(
    endpoints: list[ShardEndpoint],
    total_workers: int,
    seed_prefix: int,
) -> tuple[list[DeployedShard], list[WorkerState]]:
    """Publish and initialize `len(endpoints)` shards and mint `total_workers` worker capabilities."""
    deployed: list[DeployedShard] = []
    # 1. Publish Move packages in parallel across shards
    with ThreadPoolExecutor(max_workers=len(endpoints)) as pool:
        pkg_ids = list(pool.map(publish_package, endpoints))

    # 2. Initialize each shard's ShardConfig, AccessPolicy, CommitteeRegistry, ReplayGuard
    for idx, (ep, pkg_id) in enumerate(zip(endpoints, pkg_ids, strict=True)):
        rpc = KeepAliveRpc(ep.rpc_url)
        try:
            admin_kp = make_keypair(blake2b256(f"admin-{seed_prefix}-{ep.name}".encode()))
            request_faucet(ep.faucet_url, admin_kp.address)
            wait_for_coins(rpc, admin_kp.address)

            _, _, init_res = execute_move_call(
                rpc,
                admin_kp,
                pkg_id,
                "policy",
                "init_shard",
                [list(ep.shard_id), str(EPOCH_DURATION_MS), "0x6"],
                show_changes=True,
            )
            cfg_id = extract_created_by_suffix(init_res, "::policy::ShardConfig")
            admin_cap_id = extract_created_by_suffix(init_res, "::policy::ShardAdminCap")

            resource_id = f"door://{ep.name}/01"
            issuer_did = f"did:iota:{ep.shard_id.decode('utf-8')}:admin"
            _, _, pol_res = execute_move_call(
                rpc,
                admin_kp,
                pkg_id,
                "policy",
                "create_policy",
                [cfg_id, admin_cap_id, resource_id, issuer_did, ROLE_COORD, False],
                show_changes=True,
            )
            policy_id = extract_created_by_suffix(pol_res, "::policy::AccessPolicy")

            _, _, ver_res = execute_move_call(
                rpc,
                admin_kp,
                pkg_id,
                "cross_shard_verifier",
                "init_verifier",
                [cfg_id, admin_cap_id],
                show_changes=True,
            )
            reg_id = extract_created_by_suffix(ver_res, "::cross_shard_verifier::CommitteeRegistry")
            guard_id = extract_created_by_suffix(ver_res, "::cross_shard_verifier::ReplayGuard")

            bls_pk = bls_pubkey_from_sk(ep.bls_sk)
            deployed.append(
                DeployedShard(
                    endpoint=ep,
                    package_id=pkg_id,
                    admin_kp=admin_kp,
                    config_id=cfg_id,
                    admin_cap_id=admin_cap_id,
                    policy_id=policy_id,
                    issuer_did=issuer_did,
                    resource_id=resource_id,
                    registry_id=reg_id,
                    guard_id=guard_id,
                    bls_pk=bls_pk,
                    epoch=1,
                    state_version=1,
                )
            )
        finally:
            rpc.close()

    # 3. Cross-register committee BLS anchors across all pairs of shards
    if len(deployed) > 1:
        for dst in deployed:
            rpc = KeepAliveRpc(dst.endpoint.rpc_url)
            try:
                for src in deployed:
                    if src.endpoint.name == dst.endpoint.name:
                        continue
                    execute_move_call(
                        rpc,
                        dst.admin_kp,
                        dst.package_id,
                        "cross_shard_verifier",
                        "register_source_committee",
                        [
                            dst.registry_id,
                            dst.admin_cap_id,
                            list(src.endpoint.shard_id),
                            list(src.bls_pk),
                        ],
                    )
            finally:
                rpc.close()

    # 4. Provision worker accounts (funded on every shard in the cluster) and mint capabilities
    workers: list[WorkerState] = []
    rpcs = [KeepAliveRpc(d.endpoint.rpc_url) for d in deployed]
    try:
        for w in range(total_workers):
            home_idx = w % len(deployed)
            home = deployed[home_idx]
            kp = make_keypair(blake2b256(f"worker-{seed_prefix}-{len(deployed)}-{w}".encode()))
            for d in deployed:
                request_faucet(d.endpoint.faucet_url, kp.address)
            subject_did = f"did:iota:{home.endpoint.shard_id.decode('utf-8')}:w{w}"
            _, _, cap_res = execute_move_call(
                rpcs[home_idx],
                home.admin_kp,
                home.package_id,
                "policy",
                "issue_capability",
                [
                    home.config_id,
                    home.policy_id,
                    home.admin_cap_id,
                    home.issuer_did,
                    subject_did,
                    list(kp.pk),
                    ROLE_COORD,
                    "1000",
                    kp.address,
                ],
                show_changes=True,
            )
            cap_id = extract_created_by_suffix(cap_res, "::capability::Capability")
            workers.append(
                WorkerState(
                    worker_idx=w,
                    home_shard_idx=home_idx,
                    kp=kp,
                    cap_id=cap_id,
                    subject_did=subject_did,
                    usage_counter=0,
                )
            )

        # Wait until every worker has coins visible on every shard
        for w in workers:
            for s_idx, rpc in enumerate(rpcs):
                wait_for_coins(rpc, w.kp.address)
    finally:
        for rpc in rpcs:
            rpc.close()

    return deployed, workers


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    k = (len(ordered) - 1) * (p / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return ordered[int(k)]
    return ordered[f] * (c - k) + ordered[c] * (k - f)


def summarize_latencies(values: list[float]) -> dict[str, float | int]:
    if not values:
        return {"count": 0, "mean_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0}
    return {
        "count": len(values),
        "mean_ms": round(sum(values) / len(values), 2),
        "p50_ms": round(percentile(values, 50), 2),
        "p95_ms": round(percentile(values, 95), 2),
        "p99_ms": round(percentile(values, 99), 2),
    }


def prepare_workload(
    deployed: list[DeployedShard],
    workers: list[WorkerState],
    *,
    alpha: float,
    txs_per_worker: int,
    run_tag: str,
    seed: int,
) -> tuple[list[list[PreparedTx]], float]:
    """Pre-generate and pre-sign all intra/cross-shard payloads before timed execution."""
    rng = random.Random(seed)
    k = len(deployed)
    t0 = time.perf_counter()
    plans: list[list[PreparedTx]] = []

    for w in workers:
        home = deployed[w.home_shard_idx]
        w_plan: list[PreparedTx] = []
        for i in range(txs_per_worker):
            is_cross = k > 1 and (rng.random() < alpha)
            if not is_cross:
                sig = sign_intra_shard_challenge(
                    subject_ed_sk=w.kp.sk,
                    shard_id=home.endpoint.shard_id,
                    policy_id_hex=home.policy_id,
                    cap_id_hex=w.cap_id,
                    usage_counter=w.usage_counter,
                    epoch=home.epoch,
                )
                w.usage_counter += 1
                w_plan.append(
                    PreparedTx(
                        kind="intra",
                        target_shard_idx=w.home_shard_idx,
                        module="policy",
                        function="authorize_intra_shard",
                        args=[
                            home.config_id,
                            home.policy_id,
                            w.cap_id,
                            list(sig),
                        ],
                    )
                )
            else:
                other_indices = [idx for idx in range(k) if idx != w.home_shard_idx]
                dst_idx = rng.choice(other_indices)
                dst = deployed[dst_idx]
                nonce = f"x-{run_tag}-w{w.worker_idx}-i{i}".encode("utf-8")
                bls_sig, ed_sig = sign_cross_shard_proof(
                    bls_committee_sk=home.endpoint.bls_sk,
                    subject_ed_sk=w.kp.sk,
                    source_shard_id=home.endpoint.shard_id,
                    target_shard_id=dst.endpoint.shard_id,
                    policy_id_hex=home.policy_id,
                    issuer_did=home.issuer_did,
                    subject_did=w.subject_did,
                    subject_pubkey=w.kp.pk,
                    resource_id=home.resource_id,
                    state_version=home.state_version,
                    proof_epoch=home.epoch,
                    revoked=False,
                    nonce=nonce,
                )
                assert ed_sig is not None
                w_plan.append(
                    PreparedTx(
                        kind="cross",
                        target_shard_idx=dst_idx,
                        module="cross_shard_verifier",
                        function="verify_and_authorize_entry",
                        args=[
                            dst.config_id,
                            dst.registry_id,
                            dst.guard_id,
                            list(home.endpoint.shard_id),
                            list(dst.endpoint.shard_id),
                            home.policy_id,
                            home.issuer_did,
                            w.subject_did,
                            list(w.kp.pk),
                            home.resource_id,
                            str(home.state_version),
                            str(home.epoch),
                            list(nonce),
                            list(bls_sig),
                            list(ed_sig),
                        ],
                    )
                )
        plans.append(w_plan)

    prep_s = time.perf_counter() - t0
    return plans, prep_s


def run_point(
    deployed: list[DeployedShard],
    workers: list[WorkerState],
    *,
    mode: str,
    alpha: float,
    txs_per_worker: int,
    run_tag: str,
    seed: int,
) -> dict[str, Any]:
    plans, prep_s = prepare_workload(
        deployed,
        workers,
        alpha=alpha,
        txs_per_worker=txs_per_worker,
        run_tag=run_tag,
        seed=seed,
    )

    storage_before = {d.endpoint.name: container_data_bytes(d.endpoint.container) for d in deployed}

    t_start_box = [0.0]

    def mark_start() -> None:
        t_start_box[0] = time.perf_counter()

    barrier = threading.Barrier(len(workers), action=mark_start)
    results_lock = threading.Lock()
    intra_exec: list[float] = []
    cross_exec: list[float] = []
    intra_total: list[float] = []
    cross_total: list[float] = []
    errors: list[str] = []
    per_shard_txs = {d.endpoint.name: 0 for d in deployed}

    def worker_fn(w: WorkerState, w_plan: list[PreparedTx]) -> None:
        rpcs = [KeepAliveRpc(d.endpoint.rpc_url) for d in deployed]
        local_intra_e: list[float] = []
        local_cross_e: list[float] = []
        local_intra_t: list[float] = []
        local_cross_t: list[float] = []
        local_errs: list[str] = []
        local_counts = {d.endpoint.name: 0 for d in deployed}
        try:
            barrier.wait()
            for tx in w_plan:
                dst = deployed[tx.target_shard_idx]
                try:
                    b_ms, e_ms, _ = execute_move_call(
                        rpcs[tx.target_shard_idx],
                        w.kp,
                        dst.package_id,
                        tx.module,
                        tx.function,
                        tx.args,
                    )
                    local_counts[dst.endpoint.name] += 1
                    if tx.kind == "intra":
                        local_intra_e.append(e_ms)
                        local_intra_t.append(b_ms + e_ms)
                    else:
                        local_cross_e.append(e_ms)
                        local_cross_t.append(b_ms + e_ms)
                except Exception as exc:  # noqa: BLE001
                    local_errs.append(f"w{w.worker_idx}/{tx.kind}: {exc}")
        finally:
            for rpc in rpcs:
                rpc.close()
            with results_lock:
                intra_exec.extend(local_intra_e)
                cross_exec.extend(local_cross_e)
                intra_total.extend(local_intra_t)
                cross_total.extend(local_cross_t)
                errors.extend(local_errs)
                for s_name, cnt in local_counts.items():
                    per_shard_txs[s_name] += cnt

    threads: list[threading.Thread] = []
    for w, plan in zip(workers, plans, strict=True):
        threads.append(threading.Thread(target=worker_fn, args=(w, plan)))

    for th in threads:
        th.start()
    for th in threads:
        th.join()
    duration_s = time.perf_counter() - t_start_box[0]

    storage_after = {d.endpoint.name: container_data_bytes(d.endpoint.container) for d in deployed}
    storage_delta = {
        name: storage_after[name] - storage_before[name] for name in storage_before
    }

    all_exec = intra_exec + cross_exec
    all_total = intra_total + cross_total
    succeeded = len(all_exec)
    tps = succeeded / duration_s if duration_s > 0 else 0.0

    return {
        "mode": mode,
        "k": len(deployed),
        "alpha": alpha,
        "workers": len(workers),
        "txs_planned": len(workers) * txs_per_worker,
        "txs_succeeded": succeeded,
        "errors_count": len(errors),
        "errors_sample": errors[:3],
        "prep_signing_s": round(prep_s, 2),
        "duration_s": round(duration_s, 3),
        "tps": round(tps, 2),
        "exec_latency_ms": {
            "all": summarize_latencies(all_exec),
            "intra_shard": summarize_latencies(intra_exec),
            "cross_shard": summarize_latencies(cross_exec),
        },
        "total_latency_ms": {
            "all": summarize_latencies(all_total),
            "intra_shard": summarize_latencies(intra_total),
            "cross_shard": summarize_latencies(cross_total),
        },
        "txs_per_shard": per_shard_txs,
        "storage_delta_bytes": storage_delta,
        "storage_after_bytes": storage_after,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Concurrent JSON-RPC benchmark harness for monolithic vs. sharded IOTA Move."
    )
    parser.add_argument(
        "--modes",
        default="monolithic,sharded",
        help="Comma-separated modes to run: monolithic, sharded (default: monolithic,sharded)",
    )
    parser.add_argument(
        "--shards",
        default="2",
        help="Comma-separated shard counts k for sharded mode, e.g. 2 or 2,3 (default: 2)",
    )
    parser.add_argument(
        "--alphas",
        default="0.0,0.2,0.4,0.6,0.8",
        help="Comma-separated cross-shard ratios alpha (default: 0.0,0.2,0.4,0.6,0.8)",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=12,
        help="Total concurrent worker accounts across the cluster (default: 12)",
    )
    parser.add_argument(
        "--txs-per-worker",
        type=int,
        default=20,
        help="Transactions executed per worker per (k, alpha) point (default: 20)",
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed (default: 42)")
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON file path to save results")
    parser.add_argument("--json", action="store_true", help="Emit JSON report to stdout")
    args = parser.parse_args()

    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    shard_counts = [int(s.strip()) for s in str(args.shards).split(",") if s.strip()]
    for k_val in shard_counts:
        if k_val not in (2, 3):
            raise ValueError(f"Unsupported shard count k={k_val}; supported: 2, 3")
    alphas = [float(a.strip()) for a in args.alphas.split(",") if a.strip()]
    run_id = int(time.time())
    points: list[dict[str, Any]] = []

    if "monolithic" in modes:
        mono_deployed, mono_workers = deploy_cluster([MONOLITHIC_ENDPOINT], args.workers, run_id)
        pt = run_point(
            mono_deployed,
            mono_workers,
            mode="monolithic",
            alpha=0.0,
            txs_per_worker=args.txs_per_worker,
            run_tag=f"m{run_id}",
            seed=args.seed,
        )
        points.append(pt)

    if "sharded" in modes:
        for k_idx, k_val in enumerate(shard_counts):
            active_eps = SHARD_ENDPOINTS[:k_val]
            sharded_deployed, sharded_workers = deploy_cluster(
                active_eps, args.workers, run_id + 10 + k_idx
            )
            for idx, alpha in enumerate(alphas):
                pt = run_point(
                    sharded_deployed,
                    sharded_workers,
                    mode="sharded",
                    alpha=alpha,
                    txs_per_worker=args.txs_per_worker,
                    run_tag=f"s{run_id}-k{k_val}-a{idx}",
                    seed=args.seed + idx,
                )
                points.append(pt)

    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "config": {
            "modes": modes,
            "shards": shard_counts,
            "alphas": alphas,
            "workers": args.workers,
            "txs_per_worker": args.txs_per_worker,
            "seed": args.seed,
        },
        "results": points,
    }

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"=== IOTA Move Benchmark (workers={args.workers}, txs/worker={args.txs_per_worker}) ===")
        print(f"{'Mode':<11} {'k':>2} {'alpha':>5} {'TPS':>8} {'p50(ms)':>9} {'p95(ms)':>9} {'intra_p50':>10} {'cross_p50':>10} {'Err':>4}")
        for pt in points:
            ex = pt["exec_latency_ms"]
            print(
                f"{pt['mode']:<11} {pt['k']:>2} {pt['alpha']:>5.2f} {pt['tps']:>8.2f} "
                f"{ex['all']['p50_ms']:>9.2f} {ex['all']['p95_ms']:>9.2f} "
                f"{ex['intra_shard']['p50_ms']:>10.2f} {ex['cross_shard']['p50_ms']:>10.2f} "
                f"{pt['errors_count']:>4}"
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

# IOTA Sharding Access Control

Application-level horizontal sub-ledger sharding and epoch-bound cryptographic state proof relay for Smart Campus IoT access control on IOTA Move (`v1.36.2`).

Built as the working prototype for my STEI ITB Undergraduate Thesis (*Tugas Akhir* / IF4091).

## Architecture

```mermaid
flowchart TD
    SRC["Source Shard (S_src)<br/>ShardConfig · AccessPolicy (read) · Capability (linear)"]
    REL["Untrusted Boundary<br/>State Proof Relayer (BCS + BLS12-381 minSig 48B)<br/>Subject / Edge Device (Ed25519 64B HolderChallenge)"]
    DST["Destination Shard (S_dst)<br/>CommitteeRegistry (read) · ReplayGuard (&mut)<br/>verify_and_authorize_entry -> CrossShardAccessEvent"]

    SRC -->|"(1) Quorum proof + state_version"| REL
    REL -->|"(2) CrossShardProof + Ed25519"| DST
    SRC -.->|"(3) sync_revocation_proof_entry (<= T_epoch)"| DST
```

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| **Capability Module** | [`move/access_control/sources/capability.move`](move/access_control/sources/capability.move) | Linear `Capability` (`key, store`, no `copy`/`drop`) with explicit `burn()` revocation |
| **Policy Module** | [`move/access_control/sources/policy.move`](move/access_control/sources/policy.move) | `ShardConfig`, `ShardAdminCap` (`config_id`-bound), `AccessPolicy`, `issue_capability()`, and lock-free `authorize_intra_shard()` |
| **Cross-Shard Verifier** | [`move/access_control/sources/cross_shard_verifier.move`](move/access_control/sources/cross_shard_verifier.move) | `CommitteeRegistry` (read-only), `ReplayGuard`, canonical BCS + `blake2b256` verification, `verify_and_authorize_entry()`, `sync_revocation_proof_entry()`, and `prune_expired_nonce()` |
| **Move Unit Tests** | [`move/access_control/tests/access_control_tests.move`](move/access_control/tests/access_control_tests.move) | 16 unit tests with real BLS12-381 `minSig` & Ed25519 vectors, forged-admin, rogue-registry, and per-subject isolation regressions |
| **Docker Testbed** | [`docker-compose.yml`](docker-compose.yml), [`docker/start-shard.sh`](docker/start-shard.sh) | Independent `iotaledger/iota-tools:v1.36.2` localnets (`shard-a`, `shard-b`, optional `shard3` profile `shard-c`, and `baseline` profile `monolithic`) |
| **Relayer & Smoke Test** | [`harness/crypto_utils.py`](harness/crypto_utils.py), [`harness/smoke_test.py`](harness/smoke_test.py) | Canonical BCS encoders, BLS12-381 / Ed25519 signing, and live 2-shard end-to-end verification |
| **Benchmark & Plotting** | [`harness/bench.py`](harness/bench.py), [`harness/plot_results.py`](harness/plot_results.py) | Concurrent JSON-RPC load generator sweeping $(k, \alpha)$ across monolithic vs. sharded clusters and crossover plot renderer |

## Security Properties

- **Object-ID Binding:** `ShardAdminCap`, `AccessPolicy`, `CommitteeRegistry`, and `ReplayGuard` are bound via `config_id: ID` and `registry_id: ID`, preventing forged-admin and rogue-registry spoofing.
- **Per-Subject Causal Watermarks:** `min_subject_version` and `revoked_subjects` isolate revocations per subject so revoking one subject never blocks other subjects holding valid proofs.
- **Contention-Isolated Verification:** `CommitteeRegistry` is borrowed immutably during cross-shard authorization, isolating write contention to `&mut ReplayGuard`, while `prune_expired_nonce()` bounds nonce storage past `MAX_EPOCH_DRIFT`.

## Requirements

- `iota` CLI (`v1.36.2`)
- Docker & Docker Compose
- Python 3.12+ with [`uv`](https://docs.astral.sh/uv/)

## Quick Start

Run from the repository root (`prototype/` if inside the monorepo):

```bash
# 1. Run Move unit tests (16/16)
iota move test -p move/access_control

# 2. Start 2-shard Docker localnets (shard-a & shard-b)
docker compose up -d --wait

# 3. Run live end-to-end 2-shard smoke test
uv run --project harness python harness/smoke_test.py --json

# 4. (Optional) Start 3rd shard + monolithic baseline and run (k, alpha) benchmark sweep
docker compose --profile baseline --profile shard3 up -d --wait
uv run --project harness python harness/bench.py \
  --modes monolithic,sharded --shards 2,3 \
  --alphas 0.0,0.2,0.4,0.6,0.8 --workers 72 --txs-per-worker 10 \
  --out results.json
uv run --project harness python harness/plot_results.py results.json --png crossover.png

# 5. Stop containers
docker compose --profile baseline --profile shard3 down
```

## Verification & Preliminary Benchmark Results

- **Move Unit Suite:** `16/16` passing, 0 compiler warnings.
- **Live 2-Shard Docker Run (`COMMITTEE_SIZE=1`):**

| Scenario | Outcome | Notes |
| :--- | :--- | :--- |
| `1_intra_shard_auth` (`shard-a`) | Pass (`217.6 ms`) | Immutable `&ShardConfig` & `&AccessPolicy` reads + owned `Capability` |
| `2_cross_shard_relay` (`shard-a -> shard-b`) | Pass (`375.0 ms`) | BLS12-381 `minSig` + Ed25519 verification + `&mut ReplayGuard` commit |
| `3_replay_rejected` | Pass (abort `207`) | Reused BCS `NonceKey` rejected (`ENonceAlreadyConsumed`) |
| `4_forged_quorum_rejected` | Pass (abort `208`) | Invalid BLS signature rejected (`EInvalidQuorumSignature`) |
| `5_revocation_causal_isolation` | Pass (abort `211` / `341.1 ms`) | Revoked `subject1` rejected (`ECausalRevokedSubject`); unrevoked `subject2` succeeds |

- **Preliminary $(k, \alpha)$ Crossover Sweep** (`COMMITTEE_SIZE=1`, `0.5` CPU cap per shard container, `72` concurrent workers, `720` txs/point, `0` errors):

| Configuration | $\alpha = 0.0$ | $\alpha = 0.2$ | $\alpha = 0.4$ | $\alpha = 0.6$ | $\alpha = 0.8$ | Crossover $\alpha_{\max}$ |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Monolithic ($k=1$) | `69.52 TPS` (`912.7 ms` p50) | — | — | — | — | baseline |
| Sharded ($k=2$) | `121.41 TPS` (`506.1 ms`) | `67.65 TPS` (`854.0 ms`) | `62.07 TPS` (`894.4 ms`) | `54.15 TPS` (`1284.8 ms`) | `49.33 TPS` (`1298.8 ms`) | $\approx 0.19$ |
| Sharded ($k=3$) | `93.53 TPS` (`582.0 ms`) | `88.58 TPS` (`703.0 ms`) | `91.38 TPS` (`618.9 ms`) | `57.99 TPS` (`979.0 ms`) | `62.25 TPS` (`982.0 ms`) | $\approx 0.53$ |

# IOTA Sharding Access Control

Application-level horizontal sub-ledger sharding and epoch-bound cryptographic state proof relay for Smart Campus IoT access control on IOTA Move (`v1.36.2`).

Built as the working prototype for my STEI ITB Undergraduate Thesis (*Tugas Akhir* / IF4091).

## Architecture

```mermaid
flowchart TD
    SRC["Source Shard (S_src)<br/>ShardConfig · AccessPolicy (read) · Capability (owned, DID + usage_counter)"]
    REL["Untrusted Boundary<br/>State Proof Relayer (BCS + BLS12-381 minSig 48B + DID)<br/>Subject / Edge Device (Ed25519 64B HolderChallenge)"]
    DST["Destination Shard (S_dst)<br/>CommitteeRegistry (read) · ReplayGuard (&mut)<br/>verify_and_authorize_entry -> CrossShardAccessEvent"]

    SRC -->|"(1) Quorum proof + state_version"| REL
    REL -->|"(2) CrossShardProof + Ed25519"| DST
    SRC -.->|"(3) sync_revocation_proof_entry (<= 2T_epoch worst-case)"| DST
```

| Component | Path | Responsibility |
| :--- | :--- | :--- |
| **Capability Module** | [`move/access_control/sources/capability.move`](move/access_control/sources/capability.move) | Linear `Capability` (`key, store`, no `copy`/`drop`) binding `issuer_did`, `subject_did`, `subject_pubkey`, and `usage_counter` with explicit `burn()` revocation |
| **Policy Module** | [`move/access_control/sources/policy.move`](move/access_control/sources/policy.move) | `ShardConfig`, `ShardAdminCap` (`config_id`-bound), `AccessPolicy` (`trusted_issuer_did` check, `revoke_subject`/`reinstate_subject`), `issue_capability()`, and lock-free `authorize_intra_shard()` (canonical `IntraShardChallenge` + owned `usage_counter`) |
| **Cross-Shard Verifier** | [`move/access_control/sources/cross_shard_verifier.move`](move/access_control/sources/cross_shard_verifier.move) | `CommitteeRegistry` (read-only), `ReplayGuard`, canonical BCS + `blake2b256` verification over attested DID proofs, `verify_and_authorize_entry()`, monotonic `sync_revocation_proof_entry()`, and `prune_expired_nonce()` |
| **Move Unit Tests** | [`move/access_control/tests/access_control_tests.move`](move/access_control/tests/access_control_tests.move) | 20 unit tests with real BLS12-381 `minSig` & Ed25519 vectors, untrusted-issuer DID, intra-shard replay, duplicate-revocation replay, causal subject reinstatement, forged-admin, rogue-registry, and per-subject isolation regressions |
| **Docker Testbed** | [`docker-compose.yml`](docker-compose.yml), [`docker/start-shard.sh`](docker/start-shard.sh) | Independent `iotaledger/iota-tools:v1.36.2` localnets (`shard-a`, `shard-b`, optional `shard3` profile `shard-c`, and `baseline` profile `monolithic`) |
| **Relayer & Smoke Test** | [`harness/crypto_utils.py`](harness/crypto_utils.py), [`harness/smoke_test.py`](harness/smoke_test.py) | Canonical BCS encoders, BLS12-381 / Ed25519 signing, and live 2-shard end-to-end verification |
| **Benchmark & Plotting** | [`harness/bench.py`](harness/bench.py), [`harness/plot_results.py`](harness/plot_results.py) | Concurrent JSON-RPC load generator sweeping $(k, \alpha)$ across monolithic vs. sharded clusters and crossover plot renderer |

## Security Properties

- **Shard-Scoped W3C DID Binding:** `AccessPolicy` enforces `issuer_did == trusted_issuer_did` when minting `Capability(issuer_did, subject_did, subject_pubkey, usage_counter)`, and `CrossShardProof` embeds those attested DID fields under the `S_src` BLS12-381 quorum signature for O(1) verification on `S_dst`.
- **Object-ID Binding & Anti-Replay:** `ShardAdminCap`, `AccessPolicy`, `CommitteeRegistry`, and `ReplayGuard` are bound via `config_id: ID` and `registry_id: ID`. Intra-shard requests sign a canonical `IntraShardChallenge` bound to owned `Capability.usage_counter` (lock-free); cross-shard requests bind `HolderChallenge` to `(source_shard_id, target_shard_id, policy_id, nonce, proof_epoch)` and enforce monotonic revocation watermarks (`EStaleRevocationProof`).
- **Per-Subject Causal Watermarks & Bounded Expiry:** `min_subject_version` and `revoked_subjects` isolate revocations per subject, while `MAX_EPOCH_DRIFT = 1` caps worst-case censorship-resistant expiry at `2 * T_epoch`.
- **Contention-Isolated Verification:** `CommitteeRegistry` is borrowed immutably during cross-shard authorization, isolating write contention to `&mut ReplayGuard`, while `prune_expired_nonce()` bounds nonce storage past `proof_epoch + MAX_EPOCH_DRIFT`.

## Requirements

- `iota` CLI (`v1.36.2`)
- Docker & Docker Compose
- Python 3.12+ with [`uv`](https://docs.astral.sh/uv/)

## Quick Start

Run from the repository root (`prototype/` if inside the monorepo):

```bash
# 1. Run Move unit tests (20/20)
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

- **Move Unit Suite:** `20/20` passing, 0 compiler warnings.
- **Live 2-Shard Docker Run (`COMMITTEE_SIZE=1`, single-host loopback):**

| Scenario | Outcome | Notes |
| :--- | :--- | :--- |
| `1_intra_shard_auth` (`shard-a`) | Pass (`293.6 ms`, replay abort `108`) | Immutable `&ShardConfig`/`&AccessPolicy` + owned `&mut Capability.usage_counter`; replayed sig rejected (`EInvalidSubjectSignature`) |
| `2_cross_shard_relay` (`shard-a -> shard-b`) | Pass (`279.3 ms`) | BLS12-381 `minSig` (with attested DIDs) + Ed25519 `HolderChallenge` + `&mut ReplayGuard` commit |
| `3_replay_rejected` | Pass (abort `207`) | Reused BCS `NonceKey` rejected (`ENonceAlreadyConsumed`) |
| `4_forged_quorum_rejected` | Pass (abort `208`) | Invalid BLS signature rejected (`EInvalidQuorumSignature`) |
| `5_revocation_causal_isolation` | Pass (dup abort `215`, revoked abort `211`, other `229.5 ms`) | Duplicate revocation rejected (`EStaleRevocationProof`), revoked `subject1` rejected (`ECausalRevokedSubject`), unrevoked `subject2` succeeds |

- **Preliminary $(k, \alpha)$ Crossover Sweep** (PoC single-host loopback, `COMMITTEE_SIZE=1`, `0.5` CPU cap per shard container, `72` concurrent workers, `720` txs/point, `0` errors):

| Configuration | $\alpha = 0.0$ | $\alpha = 0.2$ | $\alpha = 0.4$ | $\alpha = 0.6$ | $\alpha = 0.8$ | Crossover $\alpha_{\max}$ |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Monolithic ($k=1$) | `95.16 TPS` (`703.6 ms` p50) | — | — | — | — | baseline |
| Sharded ($k=2$) | `186.02 TPS` (`398.5 ms`) | `106.03 TPS` (`575.1 ms`) | `98.60 TPS` (`598.6 ms`) | `85.57 TPS` (`712.0 ms`) | `71.03 TPS` (`882.9 ms`) | $\approx 0.45$ |
| Sharded ($k=3$) | `200.34 TPS` (`321.2 ms`) | `128.40 TPS` (`414.8 ms`) | `123.74 TPS` (`428.9 ms`) | `109.04 TPS` (`514.2 ms`) | `94.53 TPS` (`618.6 ms`) | $\approx 0.79$ |

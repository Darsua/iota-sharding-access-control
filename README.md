# Sharded IOTA Move Prototype (`prototype/`)

Working proof-of-concept for horizontal IOTA Move sub-ledger sharding and epoch-bound cryptographic state proof relay (`v1.36.2`).

---

## 1. Architecture & Components

```text
  [Source Shard: S_src]              [Destination Shard: S_dst]
  ShardConfig (epoch, id)            ShardConfig (epoch, id)
  AccessPolicy (state_version)       CommitteeRegistry (BLS PKs)
  Capability (no copy/drop)          ReplayGuard (nonces, watermarks)
         │                                    ▲
         │ 1. Live policy & epoch state       │
         ▼                                    │
  [Untrusted Relayer / Subject]               │
   - Packs CrossShardProof (BCS)              │ 2. verify_and_authorize
   - Attaches BLS12-381 quorum sig ───────────┘    ├─ config_id & registry_id
   - Attaches Ed25519 holder sig                   ├─ Epoch drift <= 1 (T_epoch)
                                                   ├─ Causal version & revocations
                                                   ├─ Unused BCS nonce
                                                   └─ Atomic commit + Event
```

- **Move Package (`move/access_control/`):**
  - `sources/capability.move` — Linear `Capability` (`has key, store`, no `copy`/`drop`) with explicit `burn()`.
  - `sources/policy.move` — `ShardConfig`, `ShardAdminCap` (bound by `config_id`), `AccessPolicy` (`state_version`, `revoked_subjects`), `issue_capability()`, and `authorize_intra_shard()`.
  - `sources/cross_shard_verifier.move` — `CommitteeRegistry`, `ReplayGuard`, canonical BCS + `blake2b256` proof/nonce hashing, `verify_and_authorize_entry()`, `sync_revocation_proof_entry()`, and `prune_expired_nonce()`.
  - `tests/access_control_tests.move` — 16 Move unit tests using real BLS12-381 `minSig` (`BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_`) and Ed25519 vectors.
- **Docker Multi-Shard Testbed (`docker-compose.yml`, `docker/start-shard.sh`):**
  - Runs independent `iotaledger/iota-tools:v1.36.2` localnets: `shard-a` (`19000`/`15051`/`19123`), `shard-b` (`29000`/`25051`/`29123`), plus optional `baseline` profile (`monolithic` on `39000`/`35051`/`39123`).
- **`uv` Relayer & Smoke Test (`harness/`):**
  - `harness/crypto_utils.py` — Canonical BCS encoders (`CrossShardProof`, `HolderChallenge`), `blake2b256`, BLS12-381 `minSig`, and Ed25519 signing.
  - `harness/smoke_test.py` — Isolated end-to-end test publishing to both live Docker shards and verifying intra-shard auth, cross-shard relay, replay rejection (`207`), forged quorum sig rejection (`208`), and subject-scoped revocation isolation (`211`).

---

## 2. Running Commands (`fish`)

```fish
# Run Move unit tests (16/16):
iota move test -p prototype/move/access_control

# Start 2-shard Docker localnets:
docker compose -f prototype/docker-compose.yml up -d --wait

# Run live end-to-end 2-shard smoke test:
uv run --project prototype/harness python prototype/harness/smoke_test.py --json

# Stop Docker containers when done:
docker compose -f prototype/docker-compose.yml down
```

---

## 3. Prototype Findings & Insights (24 Nov 2026)

### Observed Baseline & Live 2-Shard Measurements
- **Move Unit Suite (`iota move test`):** **16/16 passed**, 0 compiler warnings.
- **Live 2-Shard Docker Run (`COMMITTEE_SIZE=1`, single CLI subprocess per call):**
  - `1_intra_shard_auth` (`shard-a`): **PASS**, `217.6 ms` (`&ShardConfig`, `&AccessPolicy` immutable reads + owned `Capability`).
  - `2_cross_shard_relay` (`shard-a -> shard-b`): **PASS**, `375.0 ms` (`&mut ReplayGuard` consensus ordering + BLS12-381 pairing + Ed25519).
  - `3_replay_rejected`: **PASS**, aborted on-chain with `207` (`ENonceAlreadyConsumed`).
  - `4_forged_quorum_rejected`: **PASS**, aborted on-chain with `208` (`EInvalidQuorumSignature`).
  - `5_revocation_causal_isolation`: **PASS**, revoked `subject1` aborted with `211` (`ECausalRevokedSubject`); unrevoked `subject2` succeeded in `341.1 ms`.
  - **Idle `/data` Footprint (~460 checkpoints):** `ta-shard-a` = `14,594,193 B`, `ta-shard-b` = `14,680,193 B`.

### Security & Protocol Design Takeaways (for Bab III/IV)
1. **Object-ID Binding over Raw `shard_id` Labels:** Checking `shard_id: vector<u8>` alone allows anyone to mint a duplicate `ShardAdminCap` or `CommitteeRegistry` with identical bytes. Binding `ShardAdminCap`, `AccessPolicy`, `CommitteeRegistry`, and `ReplayGuard` via `config_id: ID` and `registry_id: ID` eliminates forged-admin and rogue-registry attacks.
2. **Per-Subject Causal Watermarks (`min_subject_version`):** Advancing a single policy-wide `min_policy_version` on every cross-shard auth causes one subject's revocation/re-issuance (`v2`/`v3`) to falsely reject other unrevoked subjects still holding valid `v1` proofs. Keeping `min_subject_version` + `revoked_subjects` separate from policy-wide `revoked_policies` prevents cross-subject DoS.
3. **Immutable `CommitteeRegistry` & Bounded Nonces:** Borrowing `&CommitteeRegistry` read-only avoids unnecessary consensus write-locks during cross-shard verification, isolating write contention to `&mut ReplayGuard`, while `prune_expired_nonce()` caps nonce table growth past `MAX_EPOCH_DRIFT`.

### Benchmarking Caveats (for Bab V/VI)
1. **gRPC (`50051`) Required on IOTA `v1.36.2`:** Transaction submission (`publish`/`call`) uses fullnode gRPC (`--with-faucet` binds `0.0.0.0:50051`), whereas `iota_getObject` reads remain on JSON-RPC (`9000`).
2. **In-Process Load Generator Needed for TPS Curves:** `smoke_test.py` invokes `iota client call` per tx (adding CLI subprocess overhead); full $(k, \alpha)$ throughput benchmarks must use an in-process gRPC/JSON-RPC client.
3. **Measure Storage Growth Delta:** Idle Mysticeti checkpoints add ~14 MiB per shard regardless of contract load; compare monolithic vs. sharded storage via byte delta over equal wall-clock runs.
4. **Scale Committee Size:** Use `COMMITTEE_SIZE=4` ($3f+1$, $f=1$) on `vps-darsu` for realistic BFT consensus overhead during Bab VI experiments.

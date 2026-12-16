module access_control::cross_shard_verifier;

use access_control::policy::{ShardAdminCap, ShardConfig};
use iota::bcs;
use iota::bls12381;
use iota::ed25519;
use iota::event;
use iota::hash;
use iota::table::{Self, Table};
use std::string::String;

/// Maximum epoch drift allowed between source-shard proof emission and
/// destination-shard verification. With `MAX_EPOCH_DRIFT = 1`, a proof emitted
/// in epoch `e` remains valid while `dst_epoch <= e + 1`, giving a worst-case
/// censorship-resistant expiry bound of `(MAX_EPOCH_DRIFT + 1) * T_epoch = 2 * T_epoch`.
const MAX_EPOCH_DRIFT: u64 = 1;

const ENotShardAdmin: u64 = 200;
const EWrongTargetShard: u64 = 201;
const EUnknownSourceShard: u64 = 202;
const EProofRevoked: u64 = 203;
const EEpochExpired: u64 = 204;
const ECausalRevokedPolicy: u64 = 205;
const ECausalStaleVersion: u64 = 206;
const ENonceAlreadyConsumed: u64 = 207;
const EInvalidQuorumSignature: u64 = 208;
const EInvalidSubjectSignature: u64 = 209;
const ENotRevocationProof: u64 = 210;
const ECausalRevokedSubject: u64 = 211;
const ENonceNotExpired: u64 = 212;
const ENonceNotFound: u64 = 213;
const ERegistryMismatch: u64 = 214;
const EStaleRevocationProof: u64 = 215;

public struct CrossShardProof has copy, drop {
    source_shard_id: vector<u8>,
    target_shard_id: vector<u8>,
    policy_id: ID,
    issuer_did: String,
    subject_did: String,
    subject_pubkey: vector<u8>,
    resource_id: String,
    state_version: u64,
    proof_epoch: u64,
    revoked: bool,
    nonce: vector<u8>,
}

public struct HolderChallenge has copy, drop {
    source_shard_id: vector<u8>,
    target_shard_id: vector<u8>,
    policy_id: ID,
    nonce: vector<u8>,
    proof_epoch: u64,
}

public struct NonceKey has copy, drop {
    source_shard_id: vector<u8>,
    nonce: vector<u8>,
}

public struct SubjectKey has copy, drop {
    policy_id: ID,
    subject_pubkey: vector<u8>,
}

public struct CommitteeRegistry has key {
    id: UID,
    config_id: ID,
    local_shard_id: vector<u8>,
    anchors: Table<vector<u8>, vector<u8>>,
}

public struct ReplayGuard has key {
    id: UID,
    config_id: ID,
    registry_id: ID,
    local_shard_id: vector<u8>,
    consumed_nonces: Table<vector<u8>, u64>,
    min_policy_version: Table<ID, u64>,
    revoked_policies: Table<ID, u64>,
    revoked_subjects: Table<vector<u8>, u64>,
    min_subject_version: Table<vector<u8>, u64>,
}

public struct CrossShardAccessEvent has copy, drop {
    source_shard_id: vector<u8>,
    target_shard_id: vector<u8>,
    policy_id: ID,
    resource_id: String,
    issuer_did: String,
    subject_did: String,
    subject_pubkey: vector<u8>,
    state_version: u64,
    proof_epoch: u64,
    nonce: vector<u8>,
}

public struct RevocationSyncedEvent has copy, drop {
    source_shard_id: vector<u8>,
    target_shard_id: vector<u8>,
    policy_id: ID,
    subject_pubkey: vector<u8>,
    revoked_state_version: u64,
    proof_epoch: u64,
}

public fun init_verifier(
    config: &ShardConfig,
    admin: &ShardAdminCap,
    ctx: &mut TxContext,
) {
    let config_id = object::id(config);
    assert!(admin.admin_config_id() == config_id, ENotShardAdmin);
    let local_shard_id = *config.shard_id();
    let registry = CommitteeRegistry {
        id: object::new(ctx),
        config_id,
        local_shard_id,
        anchors: table::new(ctx),
    };
    let registry_id = object::id(&registry);
    let guard = ReplayGuard {
        id: object::new(ctx),
        config_id,
        registry_id,
        local_shard_id,
        consumed_nonces: table::new(ctx),
        min_policy_version: table::new(ctx),
        revoked_policies: table::new(ctx),
        revoked_subjects: table::new(ctx),
        min_subject_version: table::new(ctx),
    };
    transfer::share_object(registry);
    transfer::share_object(guard);
}

public fun register_source_committee(
    registry: &mut CommitteeRegistry,
    admin: &ShardAdminCap,
    source_shard_id: vector<u8>,
    committee_bls_pk: vector<u8>,
) {
    assert!(admin.admin_config_id() == registry.config_id, ENotShardAdmin);
    if (registry.anchors.contains(source_shard_id)) {
        *registry.anchors.borrow_mut(source_shard_id) = committee_bls_pk;
    } else {
        registry.anchors.add(source_shard_id, committee_bls_pk);
    };
}

public fun make_proof(
    source_shard_id: vector<u8>,
    target_shard_id: vector<u8>,
    policy_id: ID,
    issuer_did: String,
    subject_did: String,
    subject_pubkey: vector<u8>,
    resource_id: String,
    state_version: u64,
    proof_epoch: u64,
    revoked: bool,
    nonce: vector<u8>,
): CrossShardProof {
    CrossShardProof {
        source_shard_id,
        target_shard_id,
        policy_id,
        issuer_did,
        subject_did,
        subject_pubkey,
        resource_id,
        state_version,
        proof_epoch,
        revoked,
        nonce,
    }
}

public fun compute_proof_digest(proof: &CrossShardProof): vector<u8> {
    let bytes = bcs::to_bytes(proof);
    hash::blake2b256(&bytes)
}

public fun compute_holder_challenge(proof: &CrossShardProof): vector<u8> {
    let challenge = HolderChallenge {
        source_shard_id: proof.source_shard_id,
        target_shard_id: proof.target_shard_id,
        policy_id: proof.policy_id,
        nonce: proof.nonce,
        proof_epoch: proof.proof_epoch,
    };
    let bytes = bcs::to_bytes(&challenge);
    hash::blake2b256(&bytes)
}

fun compute_nonce_key(source_shard_id: &vector<u8>, nonce: &vector<u8>): vector<u8> {
    let key = NonceKey {
        source_shard_id: *source_shard_id,
        nonce: *nonce,
    };
    hash::blake2b256(&bcs::to_bytes(&key))
}

fun compute_subject_revocation_key(policy_id: ID, subject_pubkey: &vector<u8>): vector<u8> {
    let key = SubjectKey {
        policy_id,
        subject_pubkey: *subject_pubkey,
    };
    hash::blake2b256(&bcs::to_bytes(&key))
}

fun upsert_max_version<K: copy + drop + store>(tbl: &mut Table<K, u64>, key: K, ver: u64) {
    if (tbl.contains(key)) {
        let cur = tbl.borrow_mut(key);
        if (ver > *cur) {
            *cur = ver;
        };
    } else {
        tbl.add(key, ver);
    };
}

/// Verifies an epoch-bound cryptographic state proof from `S_src` and atomically
/// commits the authorization + audit event on `S_dst`.
/// Takes `&CommitteeRegistry` immutably to avoid unnecessary write-lock contention.
public fun verify_and_authorize(
    config: &ShardConfig,
    registry: &CommitteeRegistry,
    guard: &mut ReplayGuard,
    proof: CrossShardProof,
    quorum_bls_sig: vector<u8>,
    subject_ed25519_sig: vector<u8>,
) {
    // 1. Target shard, object binding, and source anchor checks
    let config_id = object::id(config);
    assert!(proof.target_shard_id == *config.shard_id(), EWrongTargetShard);
    assert!(guard.config_id == config_id, EWrongTargetShard);
    assert!(registry.config_id == config_id, ERegistryMismatch);
    assert!(object::id(registry) == guard.registry_id, ERegistryMismatch);
    assert!(!proof.revoked, EProofRevoked);
    assert!(registry.anchors.contains(proof.source_shard_id), EUnknownSourceShard);

    // 2. Bounded-epoch freshness (T_epoch)
    let dst_epoch = config.current_epoch();
    assert!(
        dst_epoch <= proof.proof_epoch + MAX_EPOCH_DRIFT &&
        proof.proof_epoch <= dst_epoch + MAX_EPOCH_DRIFT,
        EEpochExpired,
    );

    // 3. Causal policy consistency (policy-wide and subject-scoped watermarks)
    if (guard.revoked_policies.contains(proof.policy_id)) {
        let revoked_ver = *guard.revoked_policies.borrow(proof.policy_id);
        assert!(proof.state_version > revoked_ver, ECausalRevokedPolicy);
    };
    if (guard.min_policy_version.contains(proof.policy_id)) {
        let min_pol_ver = *guard.min_policy_version.borrow(proof.policy_id);
        assert!(proof.state_version >= min_pol_ver, ECausalStaleVersion);
    };
    let subj_key = compute_subject_revocation_key(proof.policy_id, &proof.subject_pubkey);
    if (guard.revoked_subjects.contains(subj_key)) {
        let revoked_subj_ver = *guard.revoked_subjects.borrow(subj_key);
        assert!(proof.state_version > revoked_subj_ver, ECausalRevokedSubject);
    };
    if (guard.min_subject_version.contains(subj_key)) {
        let min_subj_ver = *guard.min_subject_version.borrow(subj_key);
        assert!(proof.state_version >= min_subj_ver, ECausalStaleVersion);
    };

    // 4. Anti-replay nonce check
    let nonce_key = compute_nonce_key(&proof.source_shard_id, &proof.nonce);
    assert!(!guard.consumed_nonces.contains(nonce_key), ENonceAlreadyConsumed);

    // 5. Proof unforgeability (BLS12-381 committee quorum + Ed25519 subject binding)
    let committee_pk = registry.anchors.borrow(proof.source_shard_id);
    let proof_digest = compute_proof_digest(&proof);
    assert!(
        bls12381::bls12381_min_sig_verify(&quorum_bls_sig, committee_pk, &proof_digest),
        EInvalidQuorumSignature,
    );
    let holder_challenge = compute_holder_challenge(&proof);
    assert!(
        ed25519::ed25519_verify(&subject_ed25519_sig, &proof.subject_pubkey, &holder_challenge),
        EInvalidSubjectSignature,
    );

    // 6. Atomic commit: record spent nonce, advance subject causal watermark, emit audit event
    guard.consumed_nonces.add(nonce_key, proof.proof_epoch);
    upsert_max_version(&mut guard.min_subject_version, subj_key, proof.state_version);

    event::emit(CrossShardAccessEvent {
        source_shard_id: proof.source_shard_id,
        target_shard_id: proof.target_shard_id,
        policy_id: proof.policy_id,
        resource_id: proof.resource_id,
        issuer_did: proof.issuer_did,
        subject_did: proof.subject_did,
        subject_pubkey: proof.subject_pubkey,
        state_version: proof.state_version,
        proof_epoch: proof.proof_epoch,
        nonce: proof.nonce,
    });
}

/// Flat primitive entry wrapper for direct CLI / JSON-RPC / relayer invocation.
public entry fun verify_and_authorize_entry(
    config: &ShardConfig,
    registry: &CommitteeRegistry,
    guard: &mut ReplayGuard,
    source_shard_id: vector<u8>,
    target_shard_id: vector<u8>,
    policy_id: ID,
    issuer_did: String,
    subject_did: String,
    subject_pubkey: vector<u8>,
    resource_id: String,
    state_version: u64,
    proof_epoch: u64,
    nonce: vector<u8>,
    quorum_bls_sig: vector<u8>,
    subject_ed25519_sig: vector<u8>,
) {
    let proof = make_proof(
        source_shard_id,
        target_shard_id,
        policy_id,
        issuer_did,
        subject_did,
        subject_pubkey,
        resource_id,
        state_version,
        proof_epoch,
        false,
        nonce,
    );
    verify_and_authorize(
        config,
        registry,
        guard,
        proof,
        quorum_bls_sig,
        subject_ed25519_sig,
    );
}

/// Relays a quorum-signed revocation proof from `S_src` so `S_dst` immediately
/// rejects stale proofs at or below `revoked.state_version`.
/// - Empty `subject_pubkey`: revokes the entire policy (`revoked_policies` + `min_policy_version`).
/// - Non-empty `subject_pubkey`: revokes only that subject (`revoked_subjects` + `min_subject_version`).
public fun sync_revocation_proof(
    config: &ShardConfig,
    registry: &CommitteeRegistry,
    guard: &mut ReplayGuard,
    proof: CrossShardProof,
    quorum_bls_sig: vector<u8>,
) {
    let config_id = object::id(config);
    assert!(proof.target_shard_id == *config.shard_id(), EWrongTargetShard);
    assert!(guard.config_id == config_id, EWrongTargetShard);
    assert!(registry.config_id == config_id, ERegistryMismatch);
    assert!(object::id(registry) == guard.registry_id, ERegistryMismatch);
    assert!(proof.revoked, ENotRevocationProof);
    assert!(registry.anchors.contains(proof.source_shard_id), EUnknownSourceShard);

    let committee_pk = registry.anchors.borrow(proof.source_shard_id);
    let proof_digest = compute_proof_digest(&proof);
    assert!(
        bls12381::bls12381_min_sig_verify(&quorum_bls_sig, committee_pk, &proof_digest),
        EInvalidQuorumSignature,
    );

    if (proof.subject_pubkey.is_empty()) {
        if (guard.revoked_policies.contains(proof.policy_id)) {
            assert!(
                proof.state_version > *guard.revoked_policies.borrow(proof.policy_id),
                EStaleRevocationProof,
            );
        };
        upsert_max_version(&mut guard.revoked_policies, proof.policy_id, proof.state_version);
        upsert_max_version(&mut guard.min_policy_version, proof.policy_id, proof.state_version);
    } else {
        let subj_key = compute_subject_revocation_key(proof.policy_id, &proof.subject_pubkey);
        if (guard.revoked_subjects.contains(subj_key)) {
            assert!(
                proof.state_version > *guard.revoked_subjects.borrow(subj_key),
                EStaleRevocationProof,
            );
        };
        upsert_max_version(&mut guard.revoked_subjects, subj_key, proof.state_version);
        upsert_max_version(&mut guard.min_subject_version, subj_key, proof.state_version);
    };

    event::emit(RevocationSyncedEvent {
        source_shard_id: proof.source_shard_id,
        target_shard_id: proof.target_shard_id,
        policy_id: proof.policy_id,
        subject_pubkey: proof.subject_pubkey,
        revoked_state_version: proof.state_version,
        proof_epoch: proof.proof_epoch,
    });
}

/// Flat primitive entry wrapper for relaying revocations via CLI / JSON-RPC.
public entry fun sync_revocation_proof_entry(
    config: &ShardConfig,
    registry: &CommitteeRegistry,
    guard: &mut ReplayGuard,
    source_shard_id: vector<u8>,
    target_shard_id: vector<u8>,
    policy_id: ID,
    issuer_did: String,
    subject_did: String,
    subject_pubkey: vector<u8>,
    resource_id: String,
    state_version: u64,
    proof_epoch: u64,
    nonce: vector<u8>,
    quorum_bls_sig: vector<u8>,
) {
    let proof = make_proof(
        source_shard_id,
        target_shard_id,
        policy_id,
        issuer_did,
        subject_did,
        subject_pubkey,
        resource_id,
        state_version,
        proof_epoch,
        true,
        nonce,
    );
    sync_revocation_proof(config, registry, guard, proof, quorum_bls_sig);
}

/// Prunes an expired consumed nonce once its epoch falls strictly outside the
/// freshness window (`consumed_epoch + MAX_EPOCH_DRIFT < current_epoch`), keeping
/// `ReplayGuard` local storage bounded over long runs.
public entry fun prune_expired_nonce(
    config: &ShardConfig,
    guard: &mut ReplayGuard,
    source_shard_id: vector<u8>,
    nonce: vector<u8>,
) {
    assert!(guard.config_id == object::id(config), EWrongTargetShard);
    let nonce_key = compute_nonce_key(&source_shard_id, &nonce);
    assert!(guard.consumed_nonces.contains(nonce_key), ENonceNotFound);
    let consumed_epoch = *guard.consumed_nonces.borrow(nonce_key);
    assert!(consumed_epoch + MAX_EPOCH_DRIFT < config.current_epoch(), ENonceNotExpired);
    guard.consumed_nonces.remove(nonce_key);
}

public fun consumed_nonce_count(guard: &ReplayGuard): u64 {
    guard.consumed_nonces.length()
}

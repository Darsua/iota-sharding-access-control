module access_control::policy;

use access_control::capability::{Self, Capability};
use iota::clock::Clock;
use iota::ed25519;
use iota::event;
use iota::table::{Self, Table};
use std::string::String;

const ENotShardAdmin: u64 = 100;
const EEpochNotElapsed: u64 = 101;
const EShardMismatch: u64 = 102;
const EPolicyMismatch: u64 = 103;
const EPolicyRevoked: u64 = 104;
const ESubjectRevoked: u64 = 105;
const ERoleMismatch: u64 = 106;
const ECapabilityExpired: u64 = 107;
const EInvalidSubjectSignature: u64 = 108;

public struct ShardAdminCap has key, store {
    id: UID,
    config_id: ID,
    shard_id: vector<u8>,
}

public struct ShardConfig has key {
    id: UID,
    shard_id: vector<u8>,
    current_epoch: u64,
    epoch_duration_ms: u64,
    epoch_started_at_ms: u64,
}

public struct AccessPolicy has key, store {
    id: UID,
    config_id: ID,
    shard_id: vector<u8>,
    resource_id: String,
    trusted_issuer_did: String,
    required_role: String,
    is_read_only: bool,
    state_version: u64,
    revoked: bool,
    revoked_subjects: Table<vector<u8>, u64>,
}

public struct PolicyUpdatedEvent has copy, drop {
    policy_id: ID,
    shard_id: vector<u8>,
    state_version: u64,
    revoked: bool,
}

public struct SubjectRevokedEvent has copy, drop {
    policy_id: ID,
    shard_id: vector<u8>,
    subject_pubkey: vector<u8>,
    state_version: u64,
}

public struct IntraShardAccessEvent has copy, drop {
    shard_id: vector<u8>,
    policy_id: ID,
    resource_id: String,
    subject_pubkey: vector<u8>,
    epoch: u64,
}

#[allow(lint(self_transfer))]
public fun init_shard(
    shard_id: vector<u8>,
    epoch_duration_ms: u64,
    clock: &Clock,
    ctx: &mut TxContext,
) {
    let config = ShardConfig {
        id: object::new(ctx),
        shard_id,
        current_epoch: 1,
        epoch_duration_ms,
        epoch_started_at_ms: clock.timestamp_ms(),
    };
    let config_id = object::id(&config);
    let admin_cap = ShardAdminCap {
        id: object::new(ctx),
        config_id,
        shard_id,
    };
    transfer::share_object(config);
    transfer::transfer(admin_cap, ctx.sender());
}

public fun advance_epoch(config: &mut ShardConfig, admin: &ShardAdminCap, clock: &Clock) {
    assert!(admin.config_id == object::id(config), ENotShardAdmin);
    let now = clock.timestamp_ms();
    assert!(now >= config.epoch_started_at_ms + config.epoch_duration_ms, EEpochNotElapsed);
    config.current_epoch = config.current_epoch + 1;
    config.epoch_started_at_ms = now;
}

public fun create_policy(
    config: &ShardConfig,
    admin: &ShardAdminCap,
    resource_id: String,
    trusted_issuer_did: String,
    required_role: String,
    is_read_only: bool,
    ctx: &mut TxContext,
) {
    let config_id = object::id(config);
    assert!(admin.config_id == config_id, ENotShardAdmin);
    let policy = AccessPolicy {
        id: object::new(ctx),
        config_id,
        shard_id: config.shard_id,
        resource_id,
        trusted_issuer_did,
        required_role,
        is_read_only,
        state_version: 1,
        revoked: false,
        revoked_subjects: table::new(ctx),
    };
    event::emit(PolicyUpdatedEvent {
        policy_id: object::id(&policy),
        shard_id: policy.shard_id,
        state_version: policy.state_version,
        revoked: false,
    });
    transfer::share_object(policy);
}

public fun update_policy(
    policy: &mut AccessPolicy,
    admin: &ShardAdminCap,
    required_role: String,
    is_read_only: bool,
) {
    assert!(admin.config_id == policy.config_id, ENotShardAdmin);
    assert!(!policy.revoked, EPolicyRevoked);
    policy.required_role = required_role;
    policy.is_read_only = is_read_only;
    policy.state_version = policy.state_version + 1;
    event::emit(PolicyUpdatedEvent {
        policy_id: object::id(policy),
        shard_id: policy.shard_id,
        state_version: policy.state_version,
        revoked: false,
    });
}

public fun revoke_subject(
    policy: &mut AccessPolicy,
    admin: &ShardAdminCap,
    subject_pubkey: vector<u8>,
) {
    assert!(admin.config_id == policy.config_id, ENotShardAdmin);
    policy.state_version = policy.state_version + 1;
    let ver = policy.state_version;
    if (policy.revoked_subjects.contains(subject_pubkey)) {
        *policy.revoked_subjects.borrow_mut(subject_pubkey) = ver;
    } else {
        policy.revoked_subjects.add(subject_pubkey, ver);
    };
    event::emit(SubjectRevokedEvent {
        policy_id: object::id(policy),
        shard_id: policy.shard_id,
        subject_pubkey,
        state_version: ver,
    });
}

public fun revoke_policy(policy: &mut AccessPolicy, admin: &ShardAdminCap) {
    assert!(admin.config_id == policy.config_id, ENotShardAdmin);
    policy.revoked = true;
    policy.state_version = policy.state_version + 1;
    event::emit(PolicyUpdatedEvent {
        policy_id: object::id(policy),
        shard_id: policy.shard_id,
        state_version: policy.state_version,
        revoked: true,
    });
}

public fun issue_capability(
    config: &ShardConfig,
    policy: &AccessPolicy,
    admin: &ShardAdminCap,
    subject_pubkey: vector<u8>,
    role: String,
    expires_at_epoch: u64,
    recipient: address,
    ctx: &mut TxContext,
) {
    let config_id = object::id(config);
    assert!(admin.config_id == config_id, ENotShardAdmin);
    assert!(policy.config_id == config_id, EShardMismatch);
    assert!(!policy.revoked, EPolicyRevoked);
    assert!(!policy.revoked_subjects.contains(subject_pubkey), ESubjectRevoked);
    assert!(role == policy.required_role, ERoleMismatch);

    let cap = capability::mint(
        config.shard_id,
        object::id(policy),
        subject_pubkey,
        role,
        config.current_epoch,
        policy.state_version,
        expires_at_epoch,
        ctx,
    );
    transfer::public_transfer(cap, recipient);
}

public fun authorize_intra_shard(
    config: &ShardConfig,
    policy: &AccessPolicy,
    cap: &Capability,
    subject_sig: vector<u8>,
    challenge: vector<u8>,
) {
    assert!(policy.config_id == object::id(config), EShardMismatch);
    assert!(*cap.source_shard_id() == config.shard_id, EShardMismatch);
    assert!(cap.policy_id() == object::id(policy), EPolicyMismatch);
    assert!(!policy.revoked, EPolicyRevoked);
    assert!(!policy.revoked_subjects.contains(*cap.subject_pubkey()), ESubjectRevoked);
    assert!(*cap.role() == policy.required_role, ERoleMismatch);
    assert!(config.current_epoch <= cap.expires_at_epoch(), ECapabilityExpired);
    assert!(
        ed25519::ed25519_verify(&subject_sig, cap.subject_pubkey(), &challenge),
        EInvalidSubjectSignature,
    );

    event::emit(IntraShardAccessEvent {
        shard_id: config.shard_id,
        policy_id: object::id(policy),
        resource_id: policy.resource_id,
        subject_pubkey: *cap.subject_pubkey(),
        epoch: config.current_epoch,
    });
}

public fun admin_config_id(admin: &ShardAdminCap): ID {
    admin.config_id
}

public fun admin_shard_id(admin: &ShardAdminCap): &vector<u8> {
    &admin.shard_id
}

public fun shard_id(config: &ShardConfig): &vector<u8> {
    &config.shard_id
}

public fun current_epoch(config: &ShardConfig): u64 {
    config.current_epoch
}

public fun policy_state_version(policy: &AccessPolicy): u64 {
    policy.state_version
}

public fun is_policy_revoked(policy: &AccessPolicy): bool {
    policy.revoked
}

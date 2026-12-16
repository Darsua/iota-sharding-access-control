module access_control::capability;

use std::string::String;

/// Linear access capability bound to a specific domain shard, policy, W3C DID
/// pair, and epoch. Intentionally omits `copy` and `drop` so Move's bytecode
/// verifier prevents arbitrary duplication or silent discarding of access rights.
public struct Capability has key, store {
    id: UID,
    source_shard_id: vector<u8>,
    policy_id: ID,
    issuer_did: String,
    subject_did: String,
    subject_pubkey: vector<u8>,
    role: String,
    issued_epoch: u64,
    policy_version: u64,
    expires_at_epoch: u64,
    usage_counter: u64,
}

public(package) fun mint(
    source_shard_id: vector<u8>,
    policy_id: ID,
    issuer_did: String,
    subject_did: String,
    subject_pubkey: vector<u8>,
    role: String,
    issued_epoch: u64,
    policy_version: u64,
    expires_at_epoch: u64,
    ctx: &mut TxContext,
): Capability {
    Capability {
        id: object::new(ctx),
        source_shard_id,
        policy_id,
        issuer_did,
        subject_did,
        subject_pubkey,
        role,
        issued_epoch,
        policy_version,
        expires_at_epoch,
        usage_counter: 0,
    }
}

public(package) fun increment_usage_counter(cap: &mut Capability) {
    cap.usage_counter = cap.usage_counter + 1;
}

/// Explicitly burns a capability object (required because `Capability` has no `drop`).
public fun burn(cap: Capability) {
    let Capability {
        id,
        source_shard_id: _,
        policy_id: _,
        issuer_did: _,
        subject_did: _,
        subject_pubkey: _,
        role: _,
        issued_epoch: _,
        policy_version: _,
        expires_at_epoch: _,
        usage_counter: _,
    } = cap;
    id.delete();
}

public fun source_shard_id(cap: &Capability): &vector<u8> {
    &cap.source_shard_id
}

public fun policy_id(cap: &Capability): ID {
    cap.policy_id
}

public fun issuer_did(cap: &Capability): &String {
    &cap.issuer_did
}

public fun subject_did(cap: &Capability): &String {
    &cap.subject_did
}

public fun subject_pubkey(cap: &Capability): &vector<u8> {
    &cap.subject_pubkey
}

public fun role(cap: &Capability): &String {
    &cap.role
}

public fun issued_epoch(cap: &Capability): u64 {
    cap.issued_epoch
}

public fun policy_version(cap: &Capability): u64 {
    cap.policy_version
}

public fun expires_at_epoch(cap: &Capability): u64 {
    cap.expires_at_epoch
}

public fun usage_counter(cap: &Capability): u64 {
    cap.usage_counter
}

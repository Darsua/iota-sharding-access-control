module access_control::capability;

use std::string::String;

/// Linear access capability bound to a specific domain shard, policy, and epoch.
/// Intentionally omits `copy` and `drop` so Move's bytecode verifier prevents
/// arbitrary duplication or silent discarding of access rights.
public struct Capability has key, store {
    id: UID,
    source_shard_id: vector<u8>,
    policy_id: ID,
    subject_pubkey: vector<u8>,
    role: String,
    issued_epoch: u64,
    policy_version: u64,
    expires_at_epoch: u64,
}

public(package) fun mint(
    source_shard_id: vector<u8>,
    policy_id: ID,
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
        subject_pubkey,
        role,
        issued_epoch,
        policy_version,
        expires_at_epoch,
    }
}

/// Explicitly burns a capability object (required because `Capability` has no `drop`).
public fun burn(cap: Capability) {
    let Capability {
        id,
        source_shard_id: _,
        policy_id: _,
        subject_pubkey: _,
        role: _,
        issued_epoch: _,
        policy_version: _,
        expires_at_epoch: _,
    } = cap;
    id.delete();
}

public fun source_shard_id(cap: &Capability): &vector<u8> {
    &cap.source_shard_id
}

public fun policy_id(cap: &Capability): ID {
    cap.policy_id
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

#[test_only]
module access_control::access_control_tests;

use access_control::capability::Capability;
use access_control::cross_shard_verifier::{
    Self,
    CommitteeRegistry,
    ReplayGuard,
};
use access_control::policy::{
    Self,
    AccessPolicy,
    ShardAdminCap,
    ShardConfig,
};
use iota::clock;
use iota::test_scenario;
use std::string;

const ADMIN: address = @0xA11CE;
const SUBJECT: address = @0xB0B;

const SRC_SHARD: vector<u8> = b"shard-ftmd-if";
const DST_SHARD: vector<u8> = b"shard-lab-sister";
const POLICY_ADDR: address = @0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa;

const BLS_PK: vector<u8> =
    x"8bd7ce3e28e36a1bc5172451cc8075159037587a724baff8c03fd7e73b0af489510ea268b595e4690e2b25598ffb944f0e234545eb7ca2315e077437229ebb6db3c3fccba1ccd690797e063c4b21ebf9335f3b23be79254739380f64f802a95a";
const ED_PK: vector<u8> =
    x"8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
const ED_PK_2: vector<u8> =
    x"8139770ea87d175f56a35466c34c7ecccb8d8a91b4ee37a25df60f5b8fc9b394";

const C1_BLS_SIG: vector<u8> =
    x"94f9fd0644a5593a451ee81a94fa0b95721e3969a33aaa98aebbbdfab5e8987d912324376b0dff0ebd6c79eadd7f21e5";
const C1_ED_SIG: vector<u8> =
    x"3dfe16cca4d6117fc4979e0b0e270167f893f308af986c29cdf0f0425b1dffdfcb7352635b7266a5ffe2debc4857c9e7c11055f79ae4a0f56d673f65c9b8b40e";

const C2_REV_BLS_SIG: vector<u8> =
    x"a282901c89655fb410a32e2f7ad6ee0b8272993ede667e39dba0831e4d9eddc0bda4f6992e36d93f6d88c2ddad05abc3";

const C3_STALE_BLS_SIG: vector<u8> =
    x"99b981ac173d47ef6215ebee96329aa3b5522f45b086e3e42fbd36c70e4cfbe2714d14b4e1075a8e17f5a2dc6d04de72";
const C3_STALE_ED_SIG: vector<u8> =
    x"53453ba3de77ecfbd194d0640bad60818db255cf484a1ab5385137676e78a2cbbcd54073f6afb34379429b35e7db21a7126062ba7ec339a175794228631dc80b";

const C4_V3_BLS_SIG: vector<u8> =
    x"831c0b742eb4360a3233aa3e8a0ce782f4a4b99f38990b23a8a0cc24b2a09af5b0ed05fb2befa1c57dd5ad23adcd0638";
const C4_V3_ED_SIG: vector<u8> =
    x"ec7ca1d9869ef93f02824219372df153e8a204479e71f2f4b55a2789e131d5a226a7dd72d08771c7fbd198a60abd501829fcad714d9bbaba04727eadde2a100f";

const C5_EXP_BLS_SIG: vector<u8> =
    x"b1ef4cc9043258e8c43bc879d56a8f8a718893f56c07512c4858eabc932b95926074c191d252a6122f3ed3c566b22f6a";
const C5_EXP_ED_SIG: vector<u8> =
    x"4da2f36ba66bbece8a9fefb2a699317d9373584ff506e16e9c7de6cae606308f353b1b2755c2108b1681314cc57fc96fe4d7697866313257bee990b96ba91c01";

const C6_OTHER_SUBJ_BLS_SIG: vector<u8> =
    x"8a7fe286098e4082c5ca0c31c0ffdf227933879199d25bd70e29569419611bc2817cfbc376c9ada69b59eb6c2c1cdd61";
const C6_OTHER_SUBJ_ED_SIG: vector<u8> =
    x"7624b654b9b969474d7ba7aa0e8bf875de31794f6128e073e444ee1a685be85765de07e0add76ef4252ee9b2ddd8d88ff957ea75549a2a91ac237e2831a0ec00";

const C7_WHOLE_POL_REV_BLS_SIG: vector<u8> =
    x"8793150ef668ccb7dffb13694b5845fcf2202e388ad8728c222b740100a06cf66a51d8ca8c85b8d658be282ab042694b";

// Ed25519 test vector from iota::ed25519_tests
const INTRA_ED_PK: vector<u8> =
    x"cc62332e34bb2d5cd69f60efbb2a36cb916c7eb458301ea36636c4dbb012bd88";
const INTRA_ED_MSG: vector<u8> =
    x"315f5bdb76d078c43b8ac0064e4a0164612b1fce77c869345bfc94c75894edd3";
const INTRA_ED_SIG: vector<u8> =
    x"cce72947906dbae4c166fc01fd096432784032be43db540909bc901dbc057992b4d655ca4f4355cf0868e1266baacf6919902969f063e74162f8f04bc4056105";

fun setup_dst_shard(scenario: &mut test_scenario::Scenario): clock::Clock {
    let clk = clock::create_for_testing(scenario.ctx());
    policy::init_shard(DST_SHARD, 60_000, &clk, scenario.ctx());
    scenario.next_tx(ADMIN);

    let config = scenario.take_shared<ShardConfig>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    cross_shard_verifier::init_verifier(&config, &admin, scenario.ctx());
    scenario.return_to_sender(admin);
    test_scenario::return_shared(config);

    scenario.next_tx(ADMIN);
    let mut registry = scenario.take_shared<CommitteeRegistry>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    cross_shard_verifier::register_source_committee(
        &mut registry,
        &admin,
        SRC_SHARD,
        BLS_PK,
    );
    scenario.return_to_sender(admin);
    test_scenario::return_shared(registry);
    clk
}

#[test]
fun test_intra_shard_authorize_and_burn() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = clock::create_for_testing(scenario.ctx());
    policy::init_shard(DST_SHARD, 60_000, &clk, scenario.ctx());

    scenario.next_tx(ADMIN);
    let config = scenario.take_shared<ShardConfig>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    policy::create_policy(
        &config,
        &admin,
        string::utf8(b"door://lab-sister/01"),
        string::utf8(b"did:iota:stei:admin"),
        string::utf8(b"Coordinator"),
        false,
        scenario.ctx(),
    );
    scenario.return_to_sender(admin);
    test_scenario::return_shared(config);

    scenario.next_tx(ADMIN);
    let config = scenario.take_shared<ShardConfig>();
    let pol = scenario.take_shared<AccessPolicy>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    policy::issue_capability(
        &config,
        &pol,
        &admin,
        INTRA_ED_PK,
        string::utf8(b"Coordinator"),
        2,
        SUBJECT,
        scenario.ctx(),
    );
    scenario.return_to_sender(admin);
    test_scenario::return_shared(pol);
    test_scenario::return_shared(config);

    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let pol = scenario.take_shared<AccessPolicy>();
    let cap = scenario.take_from_sender<Capability>();
    policy::authorize_intra_shard(&config, &pol, &cap, INTRA_ED_SIG, INTRA_ED_MSG);
    access_control::capability::burn(cap);
    test_scenario::return_shared(pol);
    test_scenario::return_shared(config);

    clk.destroy_for_testing();
    scenario.end();
}

#[test, expected_failure(abort_code = ::access_control::policy::ESubjectRevoked)]
fun test_intra_shard_rejects_revoked_subject() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = clock::create_for_testing(scenario.ctx());
    policy::init_shard(DST_SHARD, 60_000, &clk, scenario.ctx());

    scenario.next_tx(ADMIN);
    let config = scenario.take_shared<ShardConfig>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    policy::create_policy(
        &config,
        &admin,
        string::utf8(b"door://lab-sister/01"),
        string::utf8(b"did:iota:stei:admin"),
        string::utf8(b"Coordinator"),
        false,
        scenario.ctx(),
    );
    scenario.return_to_sender(admin);
    test_scenario::return_shared(config);

    scenario.next_tx(ADMIN);
    let config = scenario.take_shared<ShardConfig>();
    let mut pol = scenario.take_shared<AccessPolicy>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    policy::issue_capability(
        &config,
        &pol,
        &admin,
        INTRA_ED_PK,
        string::utf8(b"Coordinator"),
        2,
        SUBJECT,
        scenario.ctx(),
    );
    policy::revoke_subject(&mut pol, &admin, INTRA_ED_PK);
    scenario.return_to_sender(admin);
    test_scenario::return_shared(pol);
    test_scenario::return_shared(config);

    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let pol = scenario.take_shared<AccessPolicy>();
    let cap = scenario.take_from_sender<Capability>();
    policy::authorize_intra_shard(&config, &pol, &cap, INTRA_ED_SIG, INTRA_ED_MSG);
    access_control::capability::burn(cap);
    test_scenario::return_shared(pol);
    test_scenario::return_shared(config);

    clk.destroy_for_testing();
    scenario.end();
}

#[test]
fun test_cross_shard_verify_and_authorize_valid() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_dst_shard(&mut scenario);

    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let registry = scenario.take_shared<CommitteeRegistry>();
    let mut guard = scenario.take_shared<ReplayGuard>();

    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        1,
        1,
        b"nonce-001",
        C1_BLS_SIG,
        C1_ED_SIG,
    );
    assert!(cross_shard_verifier::consumed_nonce_count(&guard) == 1);

    test_scenario::return_shared(guard);
    test_scenario::return_shared(registry);
    test_scenario::return_shared(config);
    clk.destroy_for_testing();
    scenario.end();
}

#[test, expected_failure(abort_code = ::access_control::cross_shard_verifier::EInvalidQuorumSignature)]
fun test_cross_shard_rejects_forged_quorum_sig() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_dst_shard(&mut scenario);

    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let registry = scenario.take_shared<CommitteeRegistry>();
    let mut guard = scenario.take_shared<ReplayGuard>();

    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        1,
        1,
        b"nonce-001",
        C2_REV_BLS_SIG,
        C1_ED_SIG,
    );

    test_scenario::return_shared(guard);
    test_scenario::return_shared(registry);
    test_scenario::return_shared(config);
    clk.destroy_for_testing();
    scenario.end();
}

#[test, expected_failure(abort_code = ::access_control::cross_shard_verifier::ENonceAlreadyConsumed)]
fun test_cross_shard_rejects_replay_attack() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_dst_shard(&mut scenario);

    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let registry = scenario.take_shared<CommitteeRegistry>();
    let mut guard = scenario.take_shared<ReplayGuard>();

    let proof = cross_shard_verifier::make_proof(
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        1,
        1,
        false,
        b"nonce-001",
    );
    cross_shard_verifier::verify_and_authorize(
        &config,
        &registry,
        &mut guard,
        proof,
        C1_BLS_SIG,
        C1_ED_SIG,
    );
    cross_shard_verifier::verify_and_authorize(
        &config,
        &registry,
        &mut guard,
        proof,
        C1_BLS_SIG,
        C1_ED_SIG,
    );

    test_scenario::return_shared(guard);
    test_scenario::return_shared(registry);
    test_scenario::return_shared(config);
    clk.destroy_for_testing();
    scenario.end();
}

#[test, expected_failure(abort_code = ::access_control::cross_shard_verifier::ECausalRevokedSubject)]
fun test_cross_shard_causal_consistency_rejects_stale_after_subject_revocation() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_dst_shard(&mut scenario);

    scenario.next_tx(ADMIN);
    let config = scenario.take_shared<ShardConfig>();
    let registry = scenario.take_shared<CommitteeRegistry>();
    let mut guard = scenario.take_shared<ReplayGuard>();

    // Relay subject-scoped revocation at state_version=2
    cross_shard_verifier::sync_revocation_proof_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        2,
        1,
        b"nonce-rev-2",
        C2_REV_BLS_SIG,
    );

    // Stale proof for revoked subject at state_version=1 must fail
    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        1,
        1,
        b"nonce-003",
        C3_STALE_BLS_SIG,
        C3_STALE_ED_SIG,
    );

    test_scenario::return_shared(guard);
    test_scenario::return_shared(registry);
    test_scenario::return_shared(config);
    clk.destroy_for_testing();
    scenario.end();
}

#[test]
fun test_cross_shard_subject_revocation_does_not_block_other_subject() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_dst_shard(&mut scenario);

    scenario.next_tx(ADMIN);
    let config = scenario.take_shared<ShardConfig>();
    let registry = scenario.take_shared<CommitteeRegistry>();
    let mut guard = scenario.take_shared<ReplayGuard>();

    // Revoke ED_PK at state_version=2
    cross_shard_verifier::sync_revocation_proof_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        2,
        1,
        b"nonce-rev-2",
        C2_REV_BLS_SIG,
    );

    // Unrevoked subject ED_PK_2 on the same policy at state_version=1 still succeeds
    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK_2,
        string::utf8(b"door://lab-sister/01"),
        1,
        1,
        b"nonce-006",
        C6_OTHER_SUBJ_BLS_SIG,
        C6_OTHER_SUBJ_ED_SIG,
    );

    test_scenario::return_shared(guard);
    test_scenario::return_shared(registry);
    test_scenario::return_shared(config);
    clk.destroy_for_testing();
    scenario.end();
}

#[test, expected_failure(abort_code = ::access_control::cross_shard_verifier::ECausalRevokedPolicy)]
fun test_cross_shard_whole_policy_revocation_blocks_all_subjects() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_dst_shard(&mut scenario);

    scenario.next_tx(ADMIN);
    let config = scenario.take_shared<ShardConfig>();
    let registry = scenario.take_shared<CommitteeRegistry>();
    let mut guard = scenario.take_shared<ReplayGuard>();

    // Empty subject_pubkey revokes the entire policy at state_version=2
    cross_shard_verifier::sync_revocation_proof_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        vector[],
        string::utf8(b"door://lab-sister/01"),
        2,
        1,
        b"nonce-pol-rev-2",
        C7_WHOLE_POL_REV_BLS_SIG,
    );

    // Any subject with state_version <= 2 is now rejected
    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK_2,
        string::utf8(b"door://lab-sister/01"),
        1,
        1,
        b"nonce-006",
        C6_OTHER_SUBJ_BLS_SIG,
        C6_OTHER_SUBJ_ED_SIG,
    );

    test_scenario::return_shared(guard);
    test_scenario::return_shared(registry);
    test_scenario::return_shared(config);
    clk.destroy_for_testing();
    scenario.end();
}

#[test]
fun test_cross_shard_allows_newer_version_after_revocation() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_dst_shard(&mut scenario);

    scenario.next_tx(ADMIN);
    let config = scenario.take_shared<ShardConfig>();
    let registry = scenario.take_shared<CommitteeRegistry>();
    let mut guard = scenario.take_shared<ReplayGuard>();

    cross_shard_verifier::sync_revocation_proof_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        2,
        1,
        b"nonce-rev-2",
        C2_REV_BLS_SIG,
    );

    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        3,
        1,
        b"nonce-004",
        C4_V3_BLS_SIG,
        C4_V3_ED_SIG,
    );

    test_scenario::return_shared(guard);
    test_scenario::return_shared(registry);
    test_scenario::return_shared(config);
    clk.destroy_for_testing();
    scenario.end();
}

#[test, expected_failure(abort_code = ::access_control::cross_shard_verifier::EEpochExpired)]
fun test_cross_shard_rejects_expired_epoch() {
    let mut scenario = test_scenario::begin(ADMIN);
    let mut clk = setup_dst_shard(&mut scenario);

    scenario.next_tx(ADMIN);
    let mut config = scenario.take_shared<ShardConfig>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    clk.increment_for_testing(60_000);
    policy::advance_epoch(&mut config, &admin, &clk);
    clk.increment_for_testing(60_000);
    policy::advance_epoch(&mut config, &admin, &clk);
    scenario.return_to_sender(admin);
    test_scenario::return_shared(config);

    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let registry = scenario.take_shared<CommitteeRegistry>();
    let mut guard = scenario.take_shared<ReplayGuard>();

    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        3,
        1,
        b"nonce-005",
        C5_EXP_BLS_SIG,
        C5_EXP_ED_SIG,
    );

    test_scenario::return_shared(guard);
    test_scenario::return_shared(registry);
    test_scenario::return_shared(config);
    clk.destroy_for_testing();
    scenario.end();
}

#[test]
fun test_prune_expired_nonce_bounds_storage() {
    let mut scenario = test_scenario::begin(ADMIN);
    let mut clk = setup_dst_shard(&mut scenario);

    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let registry = scenario.take_shared<CommitteeRegistry>();
    let mut guard = scenario.take_shared<ReplayGuard>();
    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        1,
        1,
        b"nonce-001",
        C1_BLS_SIG,
        C1_ED_SIG,
    );
    assert!(cross_shard_verifier::consumed_nonce_count(&guard) == 1);
    test_scenario::return_shared(guard);
    test_scenario::return_shared(registry);
    test_scenario::return_shared(config);

    // Advance epoch 1 -> 2 -> 3 so epoch-1 nonce is strictly expired
    scenario.next_tx(ADMIN);
    let mut config = scenario.take_shared<ShardConfig>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    clk.increment_for_testing(60_000);
    policy::advance_epoch(&mut config, &admin, &clk);
    clk.increment_for_testing(60_000);
    policy::advance_epoch(&mut config, &admin, &clk);
    scenario.return_to_sender(admin);
    test_scenario::return_shared(config);

    scenario.next_tx(ADMIN);
    let config = scenario.take_shared<ShardConfig>();
    let mut guard = scenario.take_shared<ReplayGuard>();
    cross_shard_verifier::prune_expired_nonce(&config, &mut guard, SRC_SHARD, b"nonce-001");
    assert!(cross_shard_verifier::consumed_nonce_count(&guard) == 0);
    test_scenario::return_shared(guard);
    test_scenario::return_shared(config);

    clk.destroy_for_testing();
    scenario.end();
}

#[test, expected_failure(abort_code = ::access_control::cross_shard_verifier::ENonceNotExpired)]
fun test_prune_unexpired_nonce_fails() {
    let mut scenario = test_scenario::begin(ADMIN);
    let mut clk = setup_dst_shard(&mut scenario);

    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let registry = scenario.take_shared<CommitteeRegistry>();
    let mut guard = scenario.take_shared<ReplayGuard>();
    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        1,
        1,
        b"nonce-001",
        C1_BLS_SIG,
        C1_ED_SIG,
    );
    test_scenario::return_shared(guard);
    test_scenario::return_shared(registry);
    test_scenario::return_shared(config);

    // Epoch 2 is still within MAX_EPOCH_DRIFT=1 of epoch 1 -> pruning must abort
    scenario.next_tx(ADMIN);
    let mut config = scenario.take_shared<ShardConfig>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    clk.increment_for_testing(60_000);
    policy::advance_epoch(&mut config, &admin, &clk);
    scenario.return_to_sender(admin);
    test_scenario::return_shared(config);

    scenario.next_tx(ADMIN);
    let config = scenario.take_shared<ShardConfig>();
    let mut guard = scenario.take_shared<ReplayGuard>();
    cross_shard_verifier::prune_expired_nonce(&config, &mut guard, SRC_SHARD, b"nonce-001");
    test_scenario::return_shared(guard);
    test_scenario::return_shared(config);

    clk.destroy_for_testing();
    scenario.end();
}

#[test, expected_failure(abort_code = ::access_control::policy::ENotShardAdmin)]
fun test_forged_admin_cap_cannot_hijack_shard() {
    let attacker: address = @0xBAD;
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_dst_shard(&mut scenario);
    let real_cfg_id = test_scenario::most_recent_id_shared<ShardConfig>().destroy_some();

    // Attacker creates a second shard with identical DST_SHARD bytes
    scenario.next_tx(attacker);
    policy::init_shard(DST_SHARD, 60_000, &clk, scenario.ctx());

    scenario.next_tx(attacker);
    let real_cfg = test_scenario::take_shared_by_id<ShardConfig>(&scenario, real_cfg_id);
    let fake_admin = scenario.take_from_sender<ShardAdminCap>();
    policy::create_policy(
        &real_cfg,
        &fake_admin,
        string::utf8(b"door://lab-sister/01"),
        string::utf8(b"did:iota:attacker"),
        string::utf8(b"Admin"),
        false,
        scenario.ctx(),
    );
    scenario.return_to_sender(fake_admin);
    test_scenario::return_shared(real_cfg);

    clk.destroy_for_testing();
    scenario.end();
}

#[test, expected_failure(abort_code = ::access_control::cross_shard_verifier::ERegistryMismatch)]
fun test_rogue_committee_registry_rejected() {
    let attacker: address = @0xBAD;
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_dst_shard(&mut scenario);
    let real_cfg_id = test_scenario::most_recent_id_shared<ShardConfig>().destroy_some();
    let real_guard_id = test_scenario::most_recent_id_shared<ReplayGuard>().destroy_some();

    // Attacker initializes a rogue shard and rogue CommitteeRegistry
    scenario.next_tx(attacker);
    policy::init_shard(DST_SHARD, 60_000, &clk, scenario.ctx());

    scenario.next_tx(attacker);
    let rogue_cfg_id = test_scenario::most_recent_id_shared<ShardConfig>().destroy_some();
    let rogue_cfg = test_scenario::take_shared_by_id<ShardConfig>(&scenario, rogue_cfg_id);
    let rogue_admin = scenario.take_from_sender<ShardAdminCap>();
    cross_shard_verifier::init_verifier(&rogue_cfg, &rogue_admin, scenario.ctx());
    scenario.return_to_sender(rogue_admin);
    test_scenario::return_shared(rogue_cfg);

    scenario.next_tx(attacker);
    let rogue_reg_id = test_scenario::most_recent_id_shared<CommitteeRegistry>().destroy_some();
    let mut rogue_reg = test_scenario::take_shared_by_id<CommitteeRegistry>(&scenario, rogue_reg_id);
    let rogue_admin = scenario.take_from_sender<ShardAdminCap>();
    cross_shard_verifier::register_source_committee(
        &mut rogue_reg,
        &rogue_admin,
        SRC_SHARD,
        BLS_PK,
    );
    scenario.return_to_sender(rogue_admin);
    test_scenario::return_shared(rogue_reg);

    // Passing rogue CommitteeRegistry with real ShardConfig + ReplayGuard must abort
    scenario.next_tx(attacker);
    let real_cfg = test_scenario::take_shared_by_id<ShardConfig>(&scenario, real_cfg_id);
    let rogue_reg = test_scenario::take_shared_by_id<CommitteeRegistry>(&scenario, rogue_reg_id);
    let mut real_guard = test_scenario::take_shared_by_id<ReplayGuard>(&scenario, real_guard_id);
    cross_shard_verifier::verify_and_authorize_entry(
        &real_cfg,
        &rogue_reg,
        &mut real_guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        1,
        1,
        b"nonce-001",
        C1_BLS_SIG,
        C1_ED_SIG,
    );
    test_scenario::return_shared(real_guard);
    test_scenario::return_shared(rogue_reg);
    test_scenario::return_shared(real_cfg);

    clk.destroy_for_testing();
    scenario.end();
}

#[test]
fun test_higher_version_proof_does_not_invalidate_other_subject() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_dst_shard(&mut scenario);

    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let registry = scenario.take_shared<CommitteeRegistry>();
    let mut guard = scenario.take_shared<ReplayGuard>();

    // Subject 1 authenticates with higher state_version = 3
    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        3,
        1,
        b"nonce-004",
        C4_V3_BLS_SIG,
        C4_V3_ED_SIG,
    );

    // Subject 2 on the same policy at state_version = 1 still succeeds
    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK_2,
        string::utf8(b"door://lab-sister/01"),
        1,
        1,
        b"nonce-006",
        C6_OTHER_SUBJ_BLS_SIG,
        C6_OTHER_SUBJ_ED_SIG,
    );

    test_scenario::return_shared(guard);
    test_scenario::return_shared(registry);
    test_scenario::return_shared(config);
    clk.destroy_for_testing();
    scenario.end();
}

#[test, expected_failure(abort_code = ::access_control::cross_shard_verifier::ECausalStaleVersion)]
fun test_same_subject_stale_version_rejected() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_dst_shard(&mut scenario);

    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let registry = scenario.take_shared<CommitteeRegistry>();
    let mut guard = scenario.take_shared<ReplayGuard>();

    // Subject 1 authenticates at state_version = 3
    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        3,
        1,
        b"nonce-004",
        C4_V3_BLS_SIG,
        C4_V3_ED_SIG,
    );

    // Same subject attempting an older state_version = 1 proof must abort
    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        1,
        1,
        b"nonce-003",
        C3_STALE_BLS_SIG,
        C3_STALE_ED_SIG,
    );

    test_scenario::return_shared(guard);
    test_scenario::return_shared(registry);
    test_scenario::return_shared(config);
    clk.destroy_for_testing();
    scenario.end();
}

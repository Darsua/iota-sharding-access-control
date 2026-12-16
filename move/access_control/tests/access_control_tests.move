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

const ISSUER_DID: vector<u8> = b"did:iota:shard-ftmd-if:admin";
const DST_ISSUER_DID: vector<u8> = b"did:iota:shard-lab-sister:admin";
const ROGUE_ISSUER_DID: vector<u8> = b"did:iota:shard-rogue:admin";
const SUBJECT_DID_1: vector<u8> = b"did:iota:shard-ftmd-if:13523061";
const SUBJECT_DID_2: vector<u8> = b"did:iota:shard-ftmd-if:13523099";

const BLS_PK: vector<u8> =
    x"b14a5fa0ea39fc5a7b7d8118592e45c82ec25ae8b8dacecd852cdb61d58820ea8ca69e446f52c571bb4ae8deef9f16860a01dab812eafc23b4787cbee61de00e2fb6c91cd782f247dd33665794b637ca9dcc55ecf1347b3c208ff29b4df6de1e";
const ED_PK: vector<u8> =
    x"d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
const ED_PK_2: vector<u8> =
    x"a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0";

const C1_BLS_SIG: vector<u8> =
    x"a750428b4663fb32945220e8635b1cc9ed06292210e98313e8c20b0648424cb935355672f76ae949a687f307bbea462d";
const C1_ED_SIG: vector<u8> =
    x"725f36990033c621c14a08caf4b19ebce6262dde4f5fcdd0622d332b42d211a8f5df8df5c1a85b7c5fcc97ecb97d219b050c6d117caa1c5deb8ab9d7de12360b";

const C2_REV_BLS_SIG: vector<u8> =
    x"90c8d98657d5db58374a4e81ba03e2a127f92a0cafa8a1e5d60f569f99c84c592266f242f16c705f21f61c6a1c6d753a";

const C3_STALE_BLS_SIG: vector<u8> =
    x"84784e6caf147ee3a4c6d96c0af3523c7296bde2efa78bed2dc55cc7fe1a6f42900db8edf049e437cf9c927e60731724";
const C3_STALE_ED_SIG: vector<u8> =
    x"39a6e67bbb34a667aa7e4db7687112678fb7e76813e85b84bd4b883aa07668bf70b8ff602fb3a06d42d6e9abc7581dbb50e0db8288a1514e8a6d376329640801";

const C4_V3_BLS_SIG: vector<u8> =
    x"81f7a3beddbebc902c5296dba396057ae4dc423eb86553eb1a6ca856997a77a6c276bd5fb1aa8c0993e9e49dd8b53560";
const C4_V3_ED_SIG: vector<u8> =
    x"70e9ae8de57e88d2b8f104b06f8d160506736c974866e6d7e2d67d7ed009085c0b8b16c278912296cfa2b1a1a94563c04094aefafc057fead428240f02dd8e0a";

const C5_EXP_BLS_SIG: vector<u8> =
    x"853093675c12848041d2eef96102bbf0c1eb7e2e0ebbe3e167603783be42d6e378373dd695091a937a39d2b8994983af";
const C5_EXP_ED_SIG: vector<u8> =
    x"296794c39d1fbdb73608485099c67d1f3a3d963ee9cc2770d80006ed24327911eca777ff8d858b37ca838b899e995dadecbf17673bf697bd45de77935c559005";

const C6_OTHER_SUBJ_BLS_SIG: vector<u8> =
    x"b373f30dd4aec5213ff657f51bc3dee8afe685b2d324f1df12e9c194fcef15cd6eb98242bef9a6b59b0c869585865873";
const C6_OTHER_SUBJ_ED_SIG: vector<u8> =
    x"96213275aa8b221748940d3073e4e8311cab8432cbb96c11a211e70cd167e446d438f9fc15d17b67fb68ae2500be2d8b23ad2fe0a4cdeb9981c80942c76b3901";

const C7_WHOLE_POL_REV_BLS_SIG: vector<u8> =
    x"873f44aaeb94fa8e74ec210ed9b51f60e394a2289639c729ce18e5a2133c03e3ef9511ee54d50762a805f3a450ad5900";

const INTRA_ED_SIG_0: vector<u8> =
    x"04aaa4bfeb767ce4e7c4ffa6cceca2bb303d23a8c0e18e31ba43476a01097764c20141163e22144caa9720985d1bb1b20576917ee94c786af95f19f4bd126b02";
const INTRA_ED_SIG_1: vector<u8> =
    x"75388db29dd3a8b01b2833e7328fb99ad97574481e0923036f77b6755bfca34a065d12627164da8b1307f4c54f5e2bf7f8eb2da3c1058a096e8d44a92238fc04";

fun setup_intra_shard(scenario: &mut test_scenario::Scenario): clock::Clock {
    let clk = clock::create_for_testing(scenario.ctx());
    policy::init_shard(DST_SHARD, 60_000, &clk, scenario.ctx());

    scenario.next_tx(ADMIN);
    let config = scenario.take_shared<ShardConfig>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    policy::create_policy(
        &config,
        &admin,
        string::utf8(b"door://lab-sister/01"),
        string::utf8(DST_ISSUER_DID),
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
        string::utf8(DST_ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
        ED_PK,
        string::utf8(b"Coordinator"),
        2,
        SUBJECT,
        scenario.ctx(),
    );
    scenario.return_to_sender(admin);
    test_scenario::return_shared(pol);
    test_scenario::return_shared(config);
    clk
}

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
    let clk = setup_intra_shard(&mut scenario);

    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let pol = scenario.take_shared<AccessPolicy>();
    let mut cap = scenario.take_from_sender<Capability>();
    assert!(cap.usage_counter() == 0);
    policy::authorize_intra_shard(&config, &pol, &mut cap, INTRA_ED_SIG_0);
    assert!(cap.usage_counter() == 1);
    policy::authorize_intra_shard(&config, &pol, &mut cap, INTRA_ED_SIG_1);
    assert!(cap.usage_counter() == 2);
    access_control::capability::burn(cap);
    test_scenario::return_shared(pol);
    test_scenario::return_shared(config);

    clk.destroy_for_testing();
    scenario.end();
}

#[test, expected_failure(abort_code = ::access_control::policy::EInvalidSubjectSignature)]
fun test_intra_shard_rejects_replay_after_usage_counter_increments() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_intra_shard(&mut scenario);

    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let pol = scenario.take_shared<AccessPolicy>();
    let mut cap = scenario.take_from_sender<Capability>();
    policy::authorize_intra_shard(&config, &pol, &mut cap, INTRA_ED_SIG_0);
    assert!(cap.usage_counter() == 1);
    // Replaying the counter=0 signature now aborts because cap.usage_counter == 1
    policy::authorize_intra_shard(&config, &pol, &mut cap, INTRA_ED_SIG_0);
    access_control::capability::burn(cap);
    test_scenario::return_shared(pol);
    test_scenario::return_shared(config);

    clk.destroy_for_testing();
    scenario.end();
}

#[test, expected_failure(abort_code = ::access_control::policy::EUntrustedIssuer)]
fun test_issue_capability_rejects_untrusted_issuer_did() {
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
        string::utf8(DST_ISSUER_DID),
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
        string::utf8(ROGUE_ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
        ED_PK,
        string::utf8(b"Coordinator"),
        2,
        SUBJECT,
        scenario.ctx(),
    );
    scenario.return_to_sender(admin);
    test_scenario::return_shared(pol);
    test_scenario::return_shared(config);

    clk.destroy_for_testing();
    scenario.end();
}

#[test, expected_failure(abort_code = ::access_control::policy::ESubjectRevoked)]
fun test_intra_shard_rejects_revoked_subject() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_intra_shard(&mut scenario);

    scenario.next_tx(ADMIN);
    let mut pol = scenario.take_shared<AccessPolicy>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    policy::revoke_subject(&mut pol, &admin, ED_PK);
    scenario.return_to_sender(admin);
    test_scenario::return_shared(pol);

    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let pol = scenario.take_shared<AccessPolicy>();
    let mut cap = scenario.take_from_sender<Capability>();
    policy::authorize_intra_shard(&config, &pol, &mut cap, INTRA_ED_SIG_0);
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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

#[test, expected_failure(abort_code = ::access_control::cross_shard_verifier::EStaleRevocationProof)]
fun test_sync_revocation_proof_rejects_duplicate_replay() {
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        2,
        1,
        b"nonce-rev-2",
        C2_REV_BLS_SIG,
    );

    // Replaying the same revocation version must abort instead of spamming events
    cross_shard_verifier::sync_revocation_proof_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        2,
        1,
        b"nonce-rev-2",
        C2_REV_BLS_SIG,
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

    cross_shard_verifier::sync_revocation_proof_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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

    cross_shard_verifier::sync_revocation_proof_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_2),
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

    cross_shard_verifier::sync_revocation_proof_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        string::utf8(ISSUER_DID),
        string::utf8(b""),
        vector[],
        string::utf8(b"door://lab-sister/01"),
        2,
        1,
        b"nonce-pol-rev-2",
        C7_WHOLE_POL_REV_BLS_SIG,
    );

    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_2),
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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

    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        3,
        1,
        b"nonce-004",
        C4_V3_BLS_SIG,
        C4_V3_ED_SIG,
    );

    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_2),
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

    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        3,
        1,
        b"nonce-004",
        C4_V3_BLS_SIG,
        C4_V3_ED_SIG,
    );

    cross_shard_verifier::verify_and_authorize_entry(
        &config,
        &registry,
        &mut guard,
        SRC_SHARD,
        DST_SHARD,
        object::id_from_address(POLICY_ADDR),
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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
fun test_reinstate_subject_restores_intra_and_cross_shard_access() {
    let mut scenario = test_scenario::begin(ADMIN);
    let clk = setup_intra_shard(&mut scenario);

    // 1. Initial intra-shard authorization succeeds (v1, counter = 0 -> 1)
    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let pol = scenario.take_shared<AccessPolicy>();
    let mut cap = scenario.take_from_sender<Capability>();
    policy::authorize_intra_shard(&config, &pol, &mut cap, INTRA_ED_SIG_0);
    assert!(cap.usage_counter() == 1);
    scenario.return_to_sender(cap);
    test_scenario::return_shared(pol);
    test_scenario::return_shared(config);

    // 2. Admin revokes (v2) then administratively reinstates subject (v3)
    scenario.next_tx(ADMIN);
    let mut pol = scenario.take_shared<AccessPolicy>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    policy::revoke_subject(&mut pol, &admin, ED_PK);
    assert!(policy::policy_state_version(&pol) == 2);
    policy::reinstate_subject(&mut pol, &admin, ED_PK);
    assert!(policy::policy_state_version(&pol) == 3);
    scenario.return_to_sender(admin);
    test_scenario::return_shared(pol);

    // 3. Reinstated subject succeeds intra-shard (counter = 1 -> 2)
    scenario.next_tx(SUBJECT);
    let config = scenario.take_shared<ShardConfig>();
    let pol = scenario.take_shared<AccessPolicy>();
    let mut cap = scenario.take_from_sender<Capability>();
    policy::authorize_intra_shard(&config, &pol, &mut cap, INTRA_ED_SIG_1);
    assert!(cap.usage_counter() == 2);
    scenario.return_to_sender(cap);
    test_scenario::return_shared(pol);
    test_scenario::return_shared(config);

    // 4. On S_dst, a synced v2 revocation is superseded by a valid v3 reinstated proof
    scenario.next_tx(ADMIN);
    let config = scenario.take_shared<ShardConfig>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    cross_shard_verifier::init_verifier(&config, &admin, scenario.ctx());
    scenario.return_to_sender(admin);
    test_scenario::return_shared(config);

    scenario.next_tx(ADMIN);
    let mut registry = scenario.take_shared<CommitteeRegistry>();
    let admin = scenario.take_from_sender<ShardAdminCap>();
    cross_shard_verifier::register_source_committee(&mut registry, &admin, SRC_SHARD, BLS_PK);
    scenario.return_to_sender(admin);
    test_scenario::return_shared(registry);

    scenario.next_tx(SUBJECT);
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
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
        string::utf8(ISSUER_DID),
        string::utf8(SUBJECT_DID_1),
        ED_PK,
        string::utf8(b"door://lab-sister/01"),
        3,
        1,
        b"nonce-004",
        C4_V3_BLS_SIG,
        C4_V3_ED_SIG,
    );
    assert!(cross_shard_verifier::consumed_nonce_count(&guard) == 1);
    test_scenario::return_shared(guard);
    test_scenario::return_shared(registry);
    test_scenario::return_shared(config);

    clk.destroy_for_testing();
    scenario.end();
}

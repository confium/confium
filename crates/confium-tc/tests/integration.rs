//! Integration tests for the consolidated confium-tc crate.
//!
//! Verifies that the areas (session primitives, coordinator, kem) work
//! together via the public API.

use confium_tc::coordinator::{
    Commitment, Coordinator, Share,
    session::{SessionRequest, SessionState, SignerId},
};
use jiff::Timestamp;

fn sample_session_request() -> SessionRequest {
    SessionRequest {
        quorum_id: "test-quorum".into(),
        scheme: "FROST-ed25519".into(),
        message: vec![0u8; 32],
        threshold: 2,
        num_parties: 3,
        unlock_window_minutes: 240,
        requested_by: "test-app".into(),
    }
}

#[test]
fn coordinator_full_session_lifecycle() {
    let mut coord = Coordinator::new();
    let id = coord.create_session(sample_session_request()).unwrap();
    assert_eq!(coord.session_state(&id), Some(SessionState::Pending));

    let alice: SignerId = "alice".into();
    let bob: SignerId = "bob".into();

    coord
        .submit_commitment(&id, sample_commitment(&alice))
        .unwrap();
    coord
        .submit_commitment(&id, sample_commitment(&bob))
        .unwrap();
    assert_eq!(
        coord.session_state(&id),
        Some(SessionState::CommitmentsCollected)
    );

    coord.submit_share(&id, sample_share(&alice)).unwrap();
    coord.submit_share(&id, sample_share(&bob)).unwrap();

    let sig = coord.aggregate(&id).unwrap();
    assert!(!sig.bytes.is_empty());
    assert_eq!(coord.session_state(&id), Some(SessionState::Completed));
}

#[test]
fn coordinator_audit_records_lifecycle() {
    let mut coord = Coordinator::new();
    let id = coord.create_session(sample_session_request()).unwrap();
    coord
        .submit_commitment(&id, sample_commitment(&"alice".into()))
        .unwrap();
    coord
        .submit_commitment(&id, sample_commitment(&"bob".into()))
        .unwrap();
    coord
        .submit_share(&id, sample_share(&"alice".into()))
        .unwrap();
    coord
        .submit_share(&id, sample_share(&"bob".into()))
        .unwrap();
    coord.aggregate(&id).unwrap();

    let entries = coord.audit_log().entries_for(&id);
    assert!(entries.len() >= 5);
}

#[test]
fn kem_session_states_are_distinct() {
    use confium_tc::kem::session::KemSessionState;
    let states = [
        KemSessionState::Pending,
        KemSessionState::Round1Complete,
        KemSessionState::Completed,
        KemSessionState::Expired,
        KemSessionState::Aborted,
    ];
    for i in 0..states.len() {
        for j in (i + 1)..states.len() {
            assert_ne!(states[i], states[j], "states must be distinct");
        }
    }
}

fn sample_commitment(signer: &SignerId) -> Commitment {
    Commitment {
        signer_id: signer.clone(),
        bytes: vec![1u8; 32],
        signer_signature: vec![0u8; 64],
        submitted_at: Timestamp::now(),
    }
}

fn sample_share(signer: &SignerId) -> Share {
    Share {
        signer_id: signer.clone(),
        bytes: vec![2u8; 64],
        signer_signature: vec![0u8; 64],
        submitted_at: Timestamp::now(),
    }
}

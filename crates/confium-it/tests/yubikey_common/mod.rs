//! Shared helpers for the hardware-anchor integration tests.
//!
//! These tests need a physical OpenPGP card (YubiKey OpenPGP applet,
//! Nitrokey, Gnuk) reached over PC/SC. They are gated on
//! `TEST_OPENPGP_CARD=1` (plus `TEST_OPENPGP_PIN` for any leg that
//! signs or decrypts) and self-skip otherwise.

#![cfg(all(feature = "yubikey", not(target_arch = "wasm32")))]
#![allow(dead_code)]

use confium_store_openpgp_card::{CardError, OpenpgpCardBackend, PcscOpenpgpCardBackend};

/// Whether the hardware tests are enabled (`TEST_OPENPGP_CARD=1`).
pub fn hardware_enabled() -> bool {
    std::env::var("TEST_OPENPGP_CARD").is_ok_and(|v| v == "1")
}

/// The on-card user PIN (PW1) from `TEST_OPENPGP_PIN`.
pub fn user_pin() -> Option<String> {
    std::env::var("TEST_OPENPGP_PIN")
        .ok()
        .filter(|p| !p.is_empty())
}

/// Open the first PC/SC OpenPGP card and verify the user PIN.
///
/// Returns `None` — after printing the skip reason — when the env gate
/// is off, the PIN is missing, or no card is attached.
pub fn open_verified_card(test: &str) -> Option<PcscOpenpgpCardBackend> {
    if !hardware_enabled() {
        eprintln!("skipping {test}: set TEST_OPENPGP_CARD=1 with a card attached");
        return None;
    }
    let Some(pin) = user_pin() else {
        eprintln!("skipping {test}: set TEST_OPENPGP_PIN to run the card leg");
        return None;
    };
    let backend = match PcscOpenpgpCardBackend::open() {
        Ok(backend) => backend,
        Err(CardError::NotPresent(msg)) => {
            eprintln!("skipping {test}: no OpenPGP card attached ({msg})");
            return None;
        }
        Err(err) => panic!("open failed: {err:?}"),
    };
    backend.verify_pin(&pin).expect("user PIN verification");
    Some(backend)
}

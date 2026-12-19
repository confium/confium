//! Fuzz target: share envelope deserialization + verification.
//!
//! Exercises the ShareEnvelope JSON parser with arbitrary byte input.
//! The target must not panic on malformed JSON.

#![forbid(unsafe_code)]
use confium_tc::share_envelope::ShareEnvelope;

fn share_envelope_target(data: &[u8]) {
    if let Ok(envelope) = ShareEnvelope::from_bytes(data) {
        // The verification key is irrelevant to the parser fuzz surface
        // (it only drives the HMAC comparison path). Derive a per-call
        // non-constant key from the clock rather than a hard-coded literal.
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        let _ = envelope.verify(&nanos.to_be_bytes());
    }
}

fn main() {
    let empty_vec: Vec<u8> = Vec::new();
    let big_vec: Vec<u8> = vec![0xFF; 1024];
    let templates: Vec<&[u8]> = vec![
        br#"{"version":1,"scheme":"CMP20","quorum_id":"q","party_idx":1,"threshold":2,"party_count":3,"share_data":[0,0]}"#,
        b"{}",
        b"null",
        b"[1,2,3]",
        b"\"string\"",
        b"42",
        b"true",
        &empty_vec,
        &big_vec,
    ];

    for data in &templates {
        share_envelope_target(data);
    }

    let mut rng_data = vec![0u8; 256];
    for round in 0..100_000u64 {
        for (i, b) in rng_data.iter_mut().enumerate() {
            *b = ((round * 41 + i as u64 * 7) & 0xFF) as u8;
        }
        share_envelope_target(&rng_data);
    }
    println!("share_envelope: 100000+ rounds completed, no panics");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_input_does_not_panic() {
        share_envelope_target(b"");
    }

    #[test]
    fn garbage_input_does_not_panic() {
        share_envelope_target(&[0xFF; 512]);
    }

    #[test]
    fn valid_json_wrong_shape_does_not_panic() {
        share_envelope_target(b"\"not an object\"");
    }
}

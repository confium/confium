//! Ignored measurement harness for the two-party OT preprocessing stack
//! (#766). Prints wall-clock timings and IKNP OT counts for the streaming
//! `TwoPartyOtPreprocessor` (sequential and parallel batches) and the raw
//! IKNP extension.
//!
//! Run with:
//! `cargo test -p confium-tc-core --test ot_throughput -- --ignored --nocapture`

use std::time::Instant;

use confium_tc_core::boolean_mpc::ot::{TwoPartyOtPreprocessor, extend_ot};

/// IKNP OTs consumed per 64-lane authenticated Boolean triple:
/// 2 × 64 bits (bidirectional COT authenticated bits) + 8 × 64 bits
/// (OT-based authenticated AND gate: 2 value + 6 MAC OTs).
const OTS_PER_TRIPLE: usize = 768;

#[test]
#[ignore = "measurement: prints OT throughput timings; run with --nocapture"]
fn ot_streaming_source_throughput() {
    let pp = TwoPartyOtPreprocessor::new(8_380_417).expect("preprocessor");

    for words in [1usize, 4] {
        let start = Instant::now();
        let triples = pp.triples(words).expect("triples");
        let secs = start.elapsed().as_secs_f64();
        assert_eq!(triples[0].len(), words);
        let ots = words * OTS_PER_TRIPLE;
        eprintln!(
            "in-process triples({words}): {secs:.2} s, {ots} IKNP OTs, {:.0} OTs/s",
            ots as f64 / secs
        );
    }

    for (words, chunk, threads) in [(8usize, 4usize, 2usize), (8, 2, 4)] {
        let start = Instant::now();
        let triples = pp
            .triples_parallel(words, chunk, threads)
            .expect("parallel triples");
        let secs = start.elapsed().as_secs_f64();
        assert_eq!(triples[0].len(), words);
        let ots = words * OTS_PER_TRIPLE;
        eprintln!(
            "parallel triples({words}, chunk={chunk}, threads={threads}): {secs:.2} s, \
             {ots} IKNP OTs, {:.0} OTs/s",
            ots as f64 / secs
        );
    }

    // Raw IKNP extension (one instance: base OTs + consistency check).
    let pairs: Vec<(Vec<u8>, Vec<u8>)> = (0..128usize)
        .map(|j| (vec![(j & 0xFF) as u8; 16], vec![((j * 7) & 0xFF) as u8; 16]))
        .collect();
    let start = Instant::now();
    let (_s, r) = extend_ot(16, &pairs).expect("extend_ot");
    let secs = start.elapsed().as_secs_f64();
    assert_eq!(r.messages.len(), 128);
    eprintln!(
        "extend_ot(n_ots=128): {secs:.3} s, {:.0} OTs/s",
        128.0 / secs
    );
}

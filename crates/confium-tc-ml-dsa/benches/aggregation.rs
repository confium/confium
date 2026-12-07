//! Criterion benchmarks: threshold ML-DSA aggregation.
//!
//! Measures a full dealer ceremony and full T-of-N signing ceremonies
//! for the two deployment-relevant configurations from the bit-length
//! matrix: 2-of-3 and 3-of-5, at ML-DSA-65 (NIST category 3) and
//! ML-DSA-87 (category 5, the RNP release-key set).
//!
//! Run with `cargo bench -p confium-tc-ml-dsa`.

use std::time::Duration;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use ml_dsa::{MlDsa65, MlDsa87, SigningKey};

use confium_tc_ml_dsa::inprocess;
use confium_tc_ml_dsa::scheme::SchemeSet;

fn expanded_key<P: ml_dsa::MlDsaParams>(seed_byte: u8) -> Vec<u8> {
    let ssk = SigningKey::<P>::from_seed(&[seed_byte; 32].into());
    #[allow(deprecated)]
    ssk.expanded_key().to_expanded().to_vec()
}

fn bench_set<P: SchemeSet>(c: &mut Criterion, label: &str) {
    let mut dealer = c.benchmark_group(format!("dealer_share/{label}"));
    dealer.sample_size(10);
    dealer.measurement_time(Duration::from_secs(8));
    for (threshold, parties) in [(2u32, 3u32), (3, 5)] {
        let expanded = expanded_key::<P>(1);
        dealer.bench_function(
            BenchmarkId::new("ceremony", format!("{threshold}-of-{parties}")),
            |b| {
                b.iter(|| {
                    inprocess::dealer_keygen::<P>(&expanded, threshold, parties).expect("dealer")
                });
            },
        );
    }
    dealer.finish();

    let mut sign = c.benchmark_group(format!("threshold_sign/{label}"));
    sign.sample_size(10);
    sign.measurement_time(Duration::from_secs(8));
    for (threshold, parties) in [(2u32, 3u32), (3, 5)] {
        let expanded = expanded_key::<P>(2);
        let out = inprocess::dealer_keygen::<P>(&expanded, threshold, parties).expect("dealer");
        let shares: Vec<Vec<u8>> = out
            .shares
            .iter()
            .take(threshold as usize)
            .cloned()
            .collect();
        sign.bench_function(
            BenchmarkId::new("sign", format!("{threshold}-of-{parties}")),
            |b| {
                b.iter(|| {
                    inprocess::threshold_sign::<P>(&shares, threshold, b"benchmark message")
                        .expect("signing must succeed")
                });
            },
        );
    }
    sign.finish();
}

fn benches(c: &mut Criterion) {
    bench_set::<MlDsa65>(c, "ml-dsa-65");
    bench_set::<MlDsa87>(c, "ml-dsa-87");
}

criterion_group!(aggregation, benches);
criterion_main!(aggregation);

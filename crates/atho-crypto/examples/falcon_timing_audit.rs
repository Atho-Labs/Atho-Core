use atho_core::consensus::signatures::AthoSignatureDomain;
use atho_crypto::falcon::{generate_from_seed, sign, FalconSecretKey};
use std::hint::black_box;
use std::time::Instant;

const DEFAULT_SAMPLES: usize = 400;
const WARMUP_SAMPLES: usize = 32;

#[derive(Debug)]
struct Summary {
    mean_ns: f64,
    median_ns: u128,
    p95_ns: u128,
    p99_ns: u128,
    stddev_ns: f64,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let samples = std::env::var("ATHO_FALCON_TIMING_SAMPLES")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|value| *value >= 100)
        .unwrap_or(DEFAULT_SAMPLES);

    let key_a = generate_from_seed(&[0x11; 48])?;
    let key_b = generate_from_seed(&[0xe7; 48])?;
    let message_a = [0x00; 48];
    let message_b = [0xff; 48];

    for _ in 0..WARMUP_SAMPLES {
        measure_sign(&key_a.secret_key, &message_a)?;
        measure_sign(&key_b.secret_key, &message_b)?;
    }

    let (key_a_times, key_b_times) = paired_samples(
        samples,
        &key_a.secret_key,
        &message_a,
        &key_b.secret_key,
        &message_a,
    )?;
    let (message_a_times, message_b_times) = paired_samples(
        samples,
        &key_a.secret_key,
        &message_a,
        &key_a.secret_key,
        &message_b,
    )?;

    println!("falcon_timing_audit samples_per_class={samples} warmup={WARMUP_SAMPLES}");
    report_comparison("secret-key class", &key_a_times, &key_b_times);
    report_comparison("message class", &message_a_times, &message_b_times);
    println!(
        "interpretation=screening-only; timing signals require controlled dudect/perf/EM review"
    );
    Ok(())
}

fn paired_samples(
    samples: usize,
    left_key: &FalconSecretKey,
    left_message: &[u8],
    right_key: &FalconSecretKey,
    right_message: &[u8],
) -> Result<(Vec<u128>, Vec<u128>), Box<dyn std::error::Error>> {
    let mut left = Vec::with_capacity(samples);
    let mut right = Vec::with_capacity(samples);
    for index in 0..samples {
        if index % 2 == 0 {
            left.push(measure_sign(left_key, left_message)?);
            right.push(measure_sign(right_key, right_message)?);
        } else {
            right.push(measure_sign(right_key, right_message)?);
            left.push(measure_sign(left_key, left_message)?);
        }
    }
    Ok((left, right))
}

fn measure_sign(
    secret_key: &FalconSecretKey,
    message: &[u8],
) -> Result<u128, Box<dyn std::error::Error>> {
    let started = Instant::now();
    let signature = sign(AthoSignatureDomain::Transaction, secret_key, message)?;
    black_box(signature.as_bytes());
    Ok(started.elapsed().as_nanos())
}

fn report_comparison(label: &str, left: &[u128], right: &[u128]) {
    let left_summary = summarize(left);
    let right_summary = summarize(right);
    let ratio = if left_summary.mean_ns > right_summary.mean_ns {
        left_summary.mean_ns / right_summary.mean_ns
    } else {
        right_summary.mean_ns / left_summary.mean_ns
    };
    let t = welch_t(left, right);
    let large_screening_signal = t.abs() >= 10.0 && ratio >= 1.05;

    println!("comparison={label}");
    print_summary("class_a", &left_summary);
    print_summary("class_b", &right_summary);
    println!(
        "mean_ratio={ratio:.4} welch_t={t:.4} screening_signal={}",
        if large_screening_signal { "yes" } else { "no" }
    );
}

fn summarize(values: &[u128]) -> Summary {
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let float_values: Vec<f64> = values.iter().map(|value| *value as f64).collect();
    let mean = float_values.iter().sum::<f64>() / float_values.len() as f64;
    let variance = float_values
        .iter()
        .map(|value| {
            let delta = value - mean;
            delta * delta
        })
        .sum::<f64>()
        / (float_values.len().saturating_sub(1).max(1)) as f64;

    Summary {
        mean_ns: mean,
        median_ns: percentile(&sorted, 50),
        p95_ns: percentile(&sorted, 95),
        p99_ns: percentile(&sorted, 99),
        stddev_ns: variance.sqrt(),
    }
}

fn percentile(sorted: &[u128], percentile: usize) -> u128 {
    let index = sorted
        .len()
        .saturating_mul(percentile)
        .div_ceil(100)
        .saturating_sub(1)
        .min(sorted.len().saturating_sub(1));
    sorted[index]
}

fn welch_t(left: &[u128], right: &[u128]) -> f64 {
    let left_n = left.len() as f64;
    let right_n = right.len() as f64;
    let left = summarize(left);
    let right = summarize(right);
    let denominator = ((left.stddev_ns * left.stddev_ns / left_n)
        + (right.stddev_ns * right.stddev_ns / right_n))
        .sqrt();
    if denominator == 0.0 {
        0.0
    } else {
        (left.mean_ns - right.mean_ns) / denominator
    }
}

fn print_summary(label: &str, summary: &Summary) {
    let coefficient_of_variation = if summary.mean_ns == 0.0 {
        0.0
    } else {
        summary.stddev_ns / summary.mean_ns
    };
    println!(
        "{label} mean_ns={:.0} median_ns={} p95_ns={} p99_ns={} cv={:.4}",
        summary.mean_ns,
        summary.median_ns,
        summary.p95_ns,
        summary.p99_ns,
        coefficient_of_variation
    );
}

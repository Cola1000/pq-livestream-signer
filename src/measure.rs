//! Timing helpers for the experiments.

use std::hint::black_box;
use std::time::{Duration, Instant};

/// Statistical summary of a set of measurements.
#[derive(Debug, Clone, Copy)]
pub struct Stats {
    pub runs: usize,
    pub mean: Duration,
    pub median: Duration,
    /// Sample standard deviation.
    pub std_dev: Duration,
    pub min: Duration,
    /// Nearest-rank 95th percentile (same as pico-bench).
    pub p95: Duration,
    pub max: Duration,
}

/// Runs `f` `warmup` times without recording (to warm up caches and the
/// CPU), then `runs` times while recording the time of each call.
///
/// The result of `f` is passed through `black_box` so the optimizer does not discard it.
pub fn measure<T>(warmup: usize, runs: usize, mut f: impl FnMut() -> T) -> Stats {
    assert!(runs > 0, "runs must be at least 1");

    for _ in 0..warmup {
        black_box(f());
    }

    let samples: Vec<Duration> = (0..runs)
        .map(|_| {
            let start = Instant::now();
            black_box(f());
            start.elapsed()
        })
        .collect();
    stats(samples)
}

/// Summary of samples that have already been measured.
pub fn stats(mut samples: Vec<Duration>) -> Stats {
    let runs = samples.len();
    assert!(runs > 0, "need at least one sample");
    samples.sort_unstable();

    let secs: Vec<f64> = samples.iter().map(Duration::as_secs_f64).collect();
    let mean = secs.iter().sum::<f64>() / runs as f64;
    let variance = secs.iter().map(|s| (s - mean).powi(2)).sum::<f64>() / (runs.max(2) - 1) as f64;
    let median = if runs % 2 == 1 {
        secs[runs / 2]
    } else {
        (secs[runs / 2 - 1] + secs[runs / 2]) / 2.0
    };

    Stats {
        runs,
        mean: Duration::from_secs_f64(mean),
        median: Duration::from_secs_f64(median),
        std_dev: Duration::from_secs_f64(variance.sqrt()),
        min: samples[0],
        p95: samples[(runs * 95).div_ceil(100) - 1],
        max: samples[runs - 1],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_are_ordered() {
        let s = measure(1, 9, || (0..1000u64).sum::<u64>());
        assert_eq!(s.runs, 9);
        assert!(s.min <= s.median && s.median <= s.max);
        assert!(s.min <= s.mean && s.mean <= s.max);
        assert!(s.median <= s.p95 && s.p95 <= s.max);
    }

    #[test]
    fn p95_is_nearest_rank() {
        let s = stats((1..=20).map(Duration::from_micros).collect());
        assert_eq!(s.p95, Duration::from_micros(19));
        assert_eq!(
            stats(vec![Duration::from_micros(7)]).p95,
            Duration::from_micros(7)
        );
    }
}

//! Experiment program: measures the operations in `lib.rs` for several input
//! sizes, then saves the results to `results/` as CSV.
//!
//! Always run with the release profile so the measurements are representative:
//!     cargo run --release

use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::Path;
use std::time::Duration;

use experiment::digest;
use experiment::measure::measure;

/// Input sizes tested (bytes): 1 KiB to 1 MiB.
const SIZES: [usize; 6] = [1 << 10, 4 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20];
const WARMUP: usize = 10;
const RUNS: usize = 100;

fn main() -> io::Result<()> {
    let out_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("results");
    fs::create_dir_all(&out_dir)?;
    let out_path = out_dir.join("sha256.csv");
    let mut csv = BufWriter::new(File::create(&out_path)?);
    writeln!(
        csv,
        "size_bytes,runs,mean_us,median_us,std_dev_us,min_us,max_us,throughput_mib_s"
    )?;

    println!(
        "{:>10} {:>12} {:>12} {:>12} {:>10}",
        "size (B)", "mean (us)", "median (us)", "std (us)", "MiB/s"
    );
    for size in SIZES {
        // Fresh random input for each size
        let mut data = vec![0u8; size];
        rand::fill(&mut data[..]);

        let s = measure(WARMUP, RUNS, || digest(&data));
        let throughput = size as f64 / (1u64 << 20) as f64 / s.mean.as_secs_f64();

        writeln!(
            csv,
            "{size},{},{:.3},{:.3},{:.3},{:.3},{:.3},{throughput:.2}",
            s.runs,
            us(s.mean),
            us(s.median),
            us(s.std_dev),
            us(s.min),
            us(s.max),
        )?;
        println!(
            "{size:>10} {:>12.3} {:>12.3} {:>12.3} {throughput:>10.2}",
            us(s.mean),
            us(s.median),
            us(s.std_dev),
        );
    }
    csv.flush()?;

    println!("\nResults saved to {}", out_path.display());
    Ok(())
}

/// Duration in microseconds.
fn us(d: Duration) -> f64 {
    d.as_secs_f64() * 1e6
}

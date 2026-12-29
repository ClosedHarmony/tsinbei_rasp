//! Prints one scan as JSON: `cargo run --example scan --release`.
//! Useful as a smoke test on a desktop host without Flutter in the loop. A few worker
//! threads are spawned first so the thread-related probes see what a GUI process looks like.

fn main() {
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    for _ in 0..8 {
        let stop = stop.clone();
        std::thread::spawn(move || {
            let mut n: u64 = 0;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                n = n.wrapping_mul(6364136223846793005).wrapping_add(1);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            assert!(n != 42);
        });
    }
    let cfg = rasp_core::RaspConfig::default();
    let start = std::time::Instant::now();
    let report = rasp_core::scan(&*rasp_core::platform::platform(), &cfg);
    eprintln!("scan took {:?} ({} events)", start.elapsed(), report.events.len());
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    println!("{}", serde_json::to_string_pretty(&report).unwrap());
}

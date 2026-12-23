//! The `bench` request of the harness protocols (src/pqlatte/engines/harness.py).

use std::hint::black_box;
use std::time::Instant;

pub const MAX_BATCH: usize = 1000;

extern "C" {
    /// libc, which std links anyway. `struct rusage` is 18 longs on 64-bit Linux:
    /// user time (s, us), system time (s, us), then fields not used here.
    fn getrusage(who: i32, usage: *mut [i64; 18]) -> i32;
}

fn cpu_us() -> i64 {
    let mut u = [0; 18];
    // SAFETY: the buffer has the size of the struct the call fills; 0 is RUSAGE_SELF.
    unsafe { getrusage(0, &mut u) };
    (u[0] + u[2]) * 1_000_000 + u[1] + u[3]
}

/// Not ru_maxrss: that one starts at the size of the process that launched us.
fn peak_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let peak = status.lines().find_map(|l| l.strip_prefix("VmHWM:"));
    peak.and_then(|v| v.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

/// Runs `op` as often as asked and answers with its times, or once with its result.
pub fn run<T>(
    batch: Option<usize>,
    op: impl Fn() -> Result<T, &'static str>,
    show: impl Fn(T) -> String,
) -> Result<String, &'static str> {
    let Some(count) = batch else {
        return op().map(show);
    };
    let mut ns = Vec::with_capacity(count);
    let (wall, cpu) = (Instant::now(), cpu_us());
    for _ in 0..count {
        let start = Instant::now();
        let result = black_box(op());
        ns.push(start.elapsed().as_nanos());
        result?;
    }
    let cpu = cpu_us() - cpu;
    let mut out = format!("ok {cpu} {} {}", wall.elapsed().as_micros(), peak_kib());
    for t in ns {
        out += &format!(" {t}");
    }
    Ok(out)
}

/// Splits `bench <count>` off a request.
pub fn batch<'a, 'b>(words: &'a [&'b str]) -> Result<(Option<usize>, &'a [&'b str]), &'static str> {
    let ["bench", count, rest @ ..] = words else {
        return Ok((None, words));
    };
    match count.parse() {
        Ok(n) if (1..=MAX_BATCH).contains(&n) => Ok((Some(n), rest)),
        _ => Err("count"),
    }
}

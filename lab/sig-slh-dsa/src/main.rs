//! pqlatte-sig-harness/1 for RustCrypto's slh-dsa (see src/pqlatte/engines/sig_harness.py).
//!
//! Keys and signatures reach the crate as slices, so it judges their length.

#[path = "../../rust-bench/bench.rs"]
mod bench;

use std::io::{self, BufRead, Write};

use slh_dsa::{
    ParameterSet, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake128f,
    Shake128s, Shake192f, Shake192s, Shake256f, Shake256s, Signature, SigningKey, VerifyingKey,
};

const IMPL: &str = env!("PQLAB_IMPL");

type Batch = Option<usize>;
type Answer = Result<String, &'static str>;

/// Hex to bytes; "-" stands for the empty string.
fn unhex(s: &str) -> Result<Vec<u8>, &'static str> {
    if s == "-" {
        return Ok(Vec::new());
    }
    if s.len() % 2 != 0 {
        return Err("hex");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            s.get(i..i + 2)
                .and_then(|b| u8::from_str_radix(b, 16).ok())
                .ok_or("hex")
        })
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn keygen<P: ParameterSet>(batch: Batch, n: usize, seed: &str) -> Answer {
    let seed = unhex(seed)?;
    if seed.len() != 3 * n {
        return Err("seed length");
    }
    let (sk_seed, prf_and_pk) = seed.split_at(n);
    let (prf, pk_seed) = prf_and_pk.split_at(n);
    bench::run(
        batch,
        || Ok(SigningKey::<P>::slh_keygen_internal(sk_seed, prf, pk_seed).to_vec()),
        // FIPS 205, figure 15: the public key is the second half of the private one.
        |sk| format!("ok {} {}", hex(&sk[2 * n..]), hex(&sk)),
    )
}

fn sign<P: ParameterSet>(batch: Batch, n: usize, args: [&str; 4]) -> Answer {
    let [sk, msg, ctx, rnd] = args;
    let (sk, msg, ctx, rnd) = (unhex(sk)?, unhex(msg)?, unhex(ctx)?, unhex(rnd)?);
    if !rnd.is_empty() && rnd.len() != n {
        return Err("rnd length");
    }
    let rnd = (!rnd.is_empty()).then_some(rnd.as_slice());
    let run = || {
        let key = SigningKey::<P>::try_from(sk.as_slice()).map_err(|_| "key")?;
        let sig = key.try_sign_with_context(&msg, &ctx, rnd);
        Ok(sig.map_err(|_| "sign")?.to_vec())
    };
    bench::run(batch, run, |sig| format!("ok {}", hex(&sig)))
}

fn verify<P: ParameterSet>(batch: Batch, args: [&str; 4]) -> Answer {
    let [pk, msg, ctx, sig] = args;
    let (pk, msg, ctx, sig) = (unhex(pk)?, unhex(msg)?, unhex(ctx)?, unhex(sig)?);
    let run = || {
        let pk = VerifyingKey::<P>::try_from(pk.as_slice()).map_err(|_| "key")?;
        let sig = Signature::<P>::try_from(sig.as_slice()).map_err(|_| "signature")?;
        Ok(pk.try_verify_with_context(&msg, &ctx, &sig).is_ok())
    };
    bench::run(batch, run, |valid| format!("ok {:02x}", u8::from(valid)))
}

fn request<P: ParameterSet>(batch: Batch, n: usize, op: &str, args: &[&str]) -> Answer {
    match (op, args) {
        ("keygen", [seed]) => keygen::<P>(batch, n, seed),
        ("sign", [sk, msg, ctx, rnd]) => sign::<P>(batch, n, [sk, msg, ctx, rnd]),
        ("verify", [pk, msg, ctx, sig]) => verify::<P>(batch, [pk, msg, ctx, sig]),
        _ => Err("op"),
    }
}

fn handle(words: &[&str]) -> Answer {
    let (batch, words) = bench::batch(words)?;
    let [op, set, args @ ..] = words else {
        return match words {
            ["hello"] => Ok(format!("pqlatte-sig-harness/1 scheme=slh-dsa impl={IMPL}")),
            _ => Err("op"),
        };
    };
    match *set {
        "SHA2-128s" => request::<Sha2_128s>(batch, 16, op, args),
        "SHA2-128f" => request::<Sha2_128f>(batch, 16, op, args),
        "SHA2-192s" => request::<Sha2_192s>(batch, 24, op, args),
        "SHA2-192f" => request::<Sha2_192f>(batch, 24, op, args),
        "SHA2-256s" => request::<Sha2_256s>(batch, 32, op, args),
        "SHA2-256f" => request::<Sha2_256f>(batch, 32, op, args),
        "SHAKE-128s" => request::<Shake128s>(batch, 16, op, args),
        "SHAKE-128f" => request::<Shake128f>(batch, 16, op, args),
        "SHAKE-192s" => request::<Shake192s>(batch, 24, op, args),
        "SHAKE-192f" => request::<Shake192f>(batch, 24, op, args),
        "SHAKE-256s" => request::<Shake256s>(batch, 32, op, args),
        "SHAKE-256f" => request::<Shake256f>(batch, 32, op, args),
        _ => Err("set"),
    }
}

fn serve() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line?;
        let words: Vec<&str> = line.split_whitespace().collect();
        match handle(&words) {
            Ok(answer) => writeln!(out, "{answer}")?,
            Err(why) => writeln!(out, "err {why}")?,
        }
        out.flush()?;
    }
    Ok(())
}

fn main() -> io::Result<()> {
    // The crate keeps whole signatures on the stack.
    let worker = std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(serve)?;
    worker.join().expect("harness thread")
}

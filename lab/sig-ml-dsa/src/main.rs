//! pqlatte-sig-harness/1 for RustCrypto's ml-dsa (see src/pqlatte/engines/sig_harness.py).
//!
//! The secret key in this protocol is whatever the harness wants back later;
//! here it is the 32-byte seed. The crate's types fix every length at compile
//! time, so a wrong length is refused here, before the library sees it.

use std::io::{self, BufRead, Write};

use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed, Signature,
    VerifyingKey, B32,
};
// The key types were renamed after 0.1.0-rc.3.
#[cfg(not(feature = "rc3"))]
use ml_dsa::{ExpandedSigningKey, Keypair, MlDsaParams as KeyGen};
#[cfg(feature = "rc3")]
use ml_dsa::{KeyGen, SigningKey as ExpandedSigningKey};

const VERSION: &str = if cfg!(feature = "rc3") {
    "0.1.0-rc.3"
} else {
    "0.1.3"
};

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

fn keygen<P: KeyGen>(seed: &str) -> Answer {
    let seed = Seed::try_from(unhex(seed)?.as_slice()).map_err(|_| "seed length")?;
    let pk = public_key::<P>(&seed);
    Ok(format!("ok {} {}", hex(&pk.encode()), hex(&seed)))
}

#[cfg(feature = "rc3")]
fn public_key<P: KeyGen>(seed: &Seed) -> VerifyingKey<P> {
    ExpandedSigningKey::<P>::from_seed(seed).verifying_key()
}

#[cfg(not(feature = "rc3"))]
fn public_key<P: KeyGen>(seed: &Seed) -> VerifyingKey<P> {
    ml_dsa::SigningKey::<P>::from_seed(seed).verifying_key()
}

fn sign<P: KeyGen>(sk: &str, msg: &str, ctx: &str, rnd: &str) -> Answer {
    let seed = Seed::try_from(unhex(sk)?.as_slice()).map_err(|_| "key length")?;
    let rnd = B32::try_from(unhex(rnd)?.as_slice()).map_err(|_| "rnd length")?;
    let (msg, ctx) = (unhex(msg)?, unhex(ctx)?);
    let key = ExpandedSigningKey::<P>::from_seed(&seed);
    let sig = if rnd == B32::default() {
        key.sign_deterministic(&msg, &ctx).map_err(|_| "sign")?
    } else {
        // No public call takes rnd and a context, so build M' of FIPS 204,
        // algorithm 2, line 10.
        let len = u8::try_from(ctx.len()).map_err(|_| "context length")?;
        key.sign_internal(&[&[0, len], &ctx, &msg], &rnd)
    };
    Ok(format!("ok {}", hex(&sig.encode())))
}

fn verify<P: MlDsaParams>(pk: &str, msg: &str, ctx: &str, sig: &str) -> Answer {
    let pk = EncodedVerifyingKey::<P>::try_from(unhex(pk)?.as_slice()).map_err(|_| "key length")?;
    let sig = EncodedSignature::<P>::try_from(unhex(sig)?.as_slice()).map_err(|_| "sig length")?;
    let valid = Signature::<P>::decode(&sig).is_some_and(|sig| {
        VerifyingKey::<P>::decode(&pk).verify_with_context(
            &unhex(msg).unwrap_or_default(),
            &unhex(ctx).unwrap_or_default(),
            &sig,
        )
    });
    Ok(format!("ok {:02x}", u8::from(valid)))
}

fn request<P: KeyGen>(op: &str, args: &[&str]) -> Answer {
    match (op, args) {
        ("keygen", [seed]) => keygen::<P>(seed),
        ("sign", [sk, msg, ctx, rnd]) => sign::<P>(sk, msg, ctx, rnd),
        ("verify", [pk, msg, ctx, sig]) => verify::<P>(pk, msg, ctx, sig),
        _ => Err("op"),
    }
}

fn handle(words: &[&str]) -> Answer {
    match words {
        ["hello"] => Ok(format!(
            "pqlatte-sig-harness/1 scheme=ml-dsa impl=rustcrypto-ml-dsa-{VERSION}"
        )),
        [op, "44", args @ ..] => request::<MlDsa44>(op, args),
        [op, "65", args @ ..] => request::<MlDsa65>(op, args),
        [op, "87", args @ ..] => request::<MlDsa87>(op, args),
        _ => Err("op"),
    }
}

fn main() -> io::Result<()> {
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

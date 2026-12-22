//! pqlatte-kem-harness/1 for pqc_kyber 0.7.1 (see src/pqlatte/engines/kem_harness.py).
//!
//! pqc_kyber picks one security level at compile time (768 by default), so
//! requests for other levels are answered `err level`. Key generation and
//! encapsulation take their randomness from the request, so answers are
//! reproducible.

use std::io::{self, BufRead, Write};

use pqc_kyber::{
    decapsulate, encapsulate, keypair, CryptoRng, RngCore, KYBER_CIPHERTEXTBYTES,
    KYBER_PUBLICKEYBYTES, KYBER_SECRETKEYBYTES,
};

const LEVEL: &str = "768";
const BACKEND: &str = if cfg!(feature = "avx2") { "avx2" } else { "ref" };

/// Hands out the caller's bytes in order; a request for more is a bug.
struct Fixed<'a>(&'a [u8]);

impl RngCore for Fixed<'_> {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let (head, tail) = self.0.split_at(dest.len());
        dest.copy_from_slice(head);
        self.0 = tail;
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        if dest.len() > self.0.len() {
            return Err(rand_core::Error::new("randomness exhausted"));
        }
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Fixed<'_> {}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn handle(words: &[&str]) -> Result<String, &'static str> {
    match words {
        ["hello"] => Ok(format!(
            "pqlatte-kem-harness/1 scheme=kyber-r3 impl=pqc_kyber-0.7.1-{BACKEND}"
        )),
        [_, level, ..] if *level != LEVEL => Err("level"),
        ["keygen", _, seed] => {
            let seed = unhex(seed).ok_or("hex")?;
            if seed.len() != 64 {
                return Err("seed");
            }
            let keys = keypair(&mut Fixed(&seed)).map_err(|_| "keygen")?;
            Ok(format!("ok {} {}", hex(&keys.public), hex(&keys.secret)))
        }
        ["encaps", _, ek, m] => {
            let (ek, m) = (unhex(ek).ok_or("hex")?, unhex(m).ok_or("hex")?);
            if ek.len() != KYBER_PUBLICKEYBYTES || m.len() != 32 {
                return Err("size");
            }
            let (c, k) = encapsulate(&ek, &mut Fixed(&m)).map_err(|_| "encaps")?;
            Ok(format!("ok {} {}", hex(&c), hex(&k)))
        }
        ["decaps", _, dk, c] => {
            let (dk, c) = (unhex(dk).ok_or("hex")?, unhex(c).ok_or("hex")?);
            if dk.len() != KYBER_SECRETKEYBYTES || c.len() != KYBER_CIPHERTEXTBYTES {
                return Err("size");
            }
            let k = decapsulate(&c, &dk).map_err(|_| "decaps")?;
            Ok(format!("ok {}", hex(&k)))
        }
        _ => Err("op"),
    }
}

fn main() -> io::Result<()> {
    let stdin = io::stdin();
    let mut out = io::stdout().lock();
    for line in stdin.lock().lines() {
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

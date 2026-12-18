//! Deterministic key generation, signing and verification, with every
//! signature printed. Running it under two FLR backends and comparing
//! the output shows whether they produce the same signatures:
//!
//!     cargo run --release -p fn-dsa --example sign_dump > ieee.txt
//!     cargo run --release -p fn-dsa --example sign_dump \
//!         --features flr_spirix > spirix.txt
//!
//! Arguments: number of keys per degree (default 4), number of messages
//! per key (default 8).

use fn_dsa::{
    sign_key_size, signature_size, vrfy_key_size, CryptoRng,
    KeyPairGenerator, KeyPairGeneratorStandard, RngCore, RngError,
    SigningKey, SigningKeyStandard, VerifyingKey, VerifyingKeyStandard,
    DOMAIN_NONE, FN_DSA_LOGN_1024, FN_DSA_LOGN_512, HASH_ID_RAW, SHAKE256,
};
use std::time::Instant;

/// A SHAKE256 stream from a seed: the same bytes on every run.
struct FixedRng(SHAKE256);

impl FixedRng {
    fn new(label: &[u8], a: u64, b: u64) -> Self {
        let mut sh = SHAKE256::new();
        sh.inject(label);
        sh.inject(&a.to_le_bytes());
        sh.inject(&b.to_le_bytes());
        sh.flip();
        Self(sh)
    }
}

impl CryptoRng for FixedRng {}
impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        let mut buf = [0u8; 4];
        self.0.extract(&mut buf);
        u32::from_le_bytes(buf)
    }
    fn next_u64(&mut self) -> u64 {
        let mut buf = [0u8; 8];
        self.0.extract(&mut buf);
        u64::from_le_bytes(buf)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.extract(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), RngError> {
        self.0.extract(dest);
        Ok(())
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn main() {
    let mut args = std::env::args().skip(1);
    let keys: u64 = args.next().map(|a| a.parse().unwrap()).unwrap_or(4);
    let messages: u64 = args.next().map(|a| a.parse().unwrap()).unwrap_or(8);

    let (mut signed, mut verified) = (0u64, 0u64);
    let mut signing_time = std::time::Duration::ZERO;
    for logn in [FN_DSA_LOGN_512, FN_DSA_LOGN_1024] {
        for key in 0..keys {
            let mut kg = KeyPairGeneratorStandard::default();
            let mut sign_key = vec![0u8; sign_key_size(logn)];
            let mut vrfy_key = vec![0u8; vrfy_key_size(logn)];
            kg.keygen(logn, &mut FixedRng::new(b"key", logn as u64, key),
                &mut sign_key, &mut vrfy_key);
            let mut sk = SigningKeyStandard::decode(&sign_key).unwrap();
            let vk = VerifyingKeyStandard::decode(&vrfy_key).unwrap();
            for message in 0..messages {
                let text = format!("message {} for key {} at degree 2^{}",
                    message, key, logn);
                let mut sig = vec![0u8; signature_size(logn)];
                let start = Instant::now();
                sk.sign(&mut FixedRng::new(b"sign", key, message),
                    &DOMAIN_NONE, &HASH_ID_RAW, text.as_bytes(), &mut sig);
                signing_time += start.elapsed();
                signed += 1;
                let ok = vk.verify(&sig, &DOMAIN_NONE, &HASH_ID_RAW,
                    text.as_bytes());
                verified += ok as u64;
                println!("{} {} {} {} {}", logn, key, message,
                    if ok { "verifies" } else { "REJECTED" }, hex(&sig));
            }
        }
    }
    eprintln!("{} signatures, {} verify, {:.1} us per signature",
        signed, verified,
        signing_time.as_secs_f64() * 1e6 / signed as f64);
}

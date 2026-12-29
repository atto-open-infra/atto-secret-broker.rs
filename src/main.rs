//! One-shot helper. A trusted supervisor supplies an already-authorized
//! operation and a separate key on a private pipe. Never expose stdin to guests.
use std::io::{self, Read, Write};
fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    input.read_exact(&mut *seed)?;
    let key = ring::signature::Ed25519KeyPair::from_seed_unchecked(&*seed)
        .map_err(|_| io::Error::other("key"))?;
    drop(seed);
    let mut job = [0; 44];
    input.read_exact(&mut job)?;
    let uid = u32::from_be_bytes(job[..4].try_into().unwrap());
    let incarnation = u64::from_be_bytes(job[4..12].try_into().unwrap());
    let digest = job[12..].try_into().unwrap();
    let cap = atto_secret_broker::Capability::issue(
        uid,
        incarnation,
        std::time::Instant::now() + std::time::Duration::from_secs(1),
        digest,
    );
    let receipt = cap
        .sign(uid, incarnation, &key)
        .ok_or_else(|| io::Error::other("denied"))?;
    io::stdout().write_all(&receipt)
}

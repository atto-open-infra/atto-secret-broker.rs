//! Single-use signing capabilities. The host keeps signing material in its own process.
use ring::signature::Ed25519KeyPair;
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Instant,
};
pub struct Capability {
    uid: u32,
    incarnation: u64,
    deadline: Instant,
    message: [u8; 32],
    spent: AtomicBool,
}
impl Capability {
    pub fn issue(uid: u32, incarnation: u64, deadline: Instant, message: [u8; 32]) -> Self {
        Self {
            uid,
            incarnation,
            deadline,
            message,
            spent: AtomicBool::new(false),
        }
    }
    pub fn revoke(&self) {
        self.spent.store(true, Ordering::Release)
    }
    pub fn sign(&self, peer: u32, incarnation: u64, key: &Ed25519KeyPair) -> Option<Vec<u8>> {
        if peer != self.uid
            || incarnation == 0
            || incarnation != self.incarnation
            || Instant::now() >= self.deadline
            || self.spent.swap(true, Ordering::AcqRel)
        {
            return None;
        }
        let mut data = b"atto.secret.receipt.v1\0".to_vec();
        data.extend(peer.to_be_bytes());
        data.extend(incarnation.to_be_bytes());
        data.extend(self.message);
        Some(key.sign(&data).as_ref().to_vec())
    }
}
#[test]
fn single_use() {
    let k = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).unwrap();
    let c = Capability::issue(
        10,
        1,
        Instant::now() + std::time::Duration::from_secs(3),
        [9; 32],
    );
    assert!(c.sign(11, 1, &k).is_none());
    assert!(c.sign(10, 2, &k).is_none());
    assert!(c.sign(10, 1, &k).is_some());
    assert!(c.sign(10, 1, &k).is_none());
}

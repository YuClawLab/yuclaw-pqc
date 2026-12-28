// SPDX-License-Identifier: MPL-2.0

//! Local diagnostics. Includes API serialization, excludes disk and process startup.
use std::{hint::black_box, time::Instant};
use yuclaw_pqc::{
    PrivateKey,
    guard::{Environment, Request, Scenario},
};
fn measure<T>(label: &str, mut op: impl FnMut() -> T) {
    for _ in 0..20 {
        black_box(op());
    }
    let mut times = Vec::with_capacity(500);
    for _ in 0..500 {
        let start = Instant::now();
        black_box(op());
        times.push(start.elapsed().as_nanos());
    }
    times.sort_unstable();
    println!(
        "{label} median {:.1} us, p95 {:.1} us",
        times[249] as f64 / 1000.0,
        times[474] as f64 / 1000.0
    );
}
fn main() {
    let key = PrivateKey::generate().unwrap();
    let pin = key.public();
    let req = Request::new(Environment::Test, Scenario::Suite, [0; 32]);
    let approval = req.approve(&key).unwrap();
    println!(
        "{} CSV bytes, {} transcript bytes, {} signature bytes, {} public DER bytes",
        req.fixture().len(),
        req.transcript().len(),
        approval.len(),
        pin.to_der().unwrap().len()
    );
    measure("Key generation", || PrivateKey::generate().unwrap());
    measure("Approval", || req.approve(&key).unwrap());
    measure("Verify + generate CSV", || {
        req.materialize(&pin, &approval).unwrap()
    });
}

// SPDX-License-Identifier: MPL-2.0

use yuclaw_pqc::{
    PrivateKey, PublicKey, Result,
    guard::{Environment, Job, Scenario},
};
fn main() -> Result<()> {
    let signer = PrivateKey::generate()?;
    let der = signer.public().to_der()?;
    let invoice = b"DEMO-42 CAD 200.00";
    let sig = signer.sign(invoice)?;
    let verifier = PublicKey::from_der(&der)?;
    verifier.verify(invoice, &sig)?;
    assert!(verifier.verify(b"DEMO-42 CAD 250.00", &sig).is_err());
    assert!(
        PrivateKey::generate()?
            .public()
            .verify(invoice, &sig)
            .is_err()
    );
    println!(
        "PASS commercial-style app signs invoice, imports public key, verifies, rejects changed amount and wrong key"
    );
    let authority = PrivateKey::generate()?;
    let pin = authority.public();
    let job = Job::start(&pin, Environment::Test, Scenario::Shortfall)?;
    let ticket = job.request().approve(&authority)?;
    let records = job.admit(&ticket)?;
    assert!(records.contains("DEMO-B"));
    assert!(
        Job::start(&pin, Environment::Test, Scenario::Shortfall)?
            .admit(&ticket)
            .is_err()
    );
    println!(
        "PASS separate key issues fixture approval, app admits expected case, fresh job rejects replay"
    );
    Ok(())
}

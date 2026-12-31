// SPDX-License-Identifier: MPL-2.0

//! Only approval signatures move between systems. Materialize from local constants.
use crate::{Error, PrivateKey, PublicKey, Result};

const CONTEXT: &[u8] = b"YuClaw.ca/v11/fixture-v2/ML-DSA-87";
const HEADER: &str = "case_id,name,sin,alberta_health_number,date_of_birth,address,opening_cad_cents,payroll_cad_cents,receipt_cad_cents\n";
const BALANCED: &str =
    "DEMO-A,TEST PERSON A,TEST-SIN-A,TEST-PHN-A,TEST-DOB-A,TEST-ADDRESS-A,150000,100000,50000\n";
const SHORTFALL: &str =
    "DEMO-B,TEST PERSON B,TEST-SIN-B,TEST-PHN-B,TEST-DOB-B,TEST-ADDRESS-B,80000,100000,0\n";
const EXACT: &str =
    "DEMO-C,TEST PERSON C,TEST-SIN-C,TEST-PHN-C,TEST-DOB-C,TEST-ADDRESS-C,75000,100000,25000\n";

#[derive(Clone, Copy, Debug)]
pub enum Environment {
    Dev,
    Test,
}
#[derive(Clone, Copy, Debug)]
pub enum Scenario {
    Payroll,
    Shortfall,
    BreakEven,
    Suite,
}

#[derive(Clone, Copy)]
pub struct Request {
    environment: Environment,
    scenario: Scenario,
    challenge: [u8; 32],
}
impl Request {
    /// Reconstruct a request on the approval side from the verifier's trusted job.
    pub fn new(environment: Environment, scenario: Scenario, challenge: [u8; 32]) -> Self {
        Self {
            environment,
            scenario,
            challenge,
        }
    }
    pub fn challenge(&self) -> [u8; 32] {
        self.challenge
    }
    /// Exact data that will be built locally. No untrusted bytes can enter these records.
    pub fn fixture(&self) -> String {
        let mut out = String::from(HEADER);
        match self.scenario {
            Scenario::Payroll => out.push_str(BALANCED),
            Scenario::Shortfall => out.push_str(SHORTFALL),
            Scenario::BreakEven => out.push_str(EXACT),
            Scenario::Suite => {
                out.push_str(BALANCED);
                out.push_str(SHORTFALL);
                out.push_str(EXACT);
            }
        }
        out
    }
    /// Fixed prefix, one-byte environment and scenario, 32-byte nonce, exact CSV to EOF.
    pub fn transcript(&self) -> Vec<u8> {
        let mut out = b"YUCLAW11/FIXTURE/2\0".to_vec();
        out.push(match self.environment {
            Environment::Dev => 1,
            Environment::Test => 2,
        });
        out.push(match self.scenario {
            Scenario::Payroll => 1,
            Scenario::Shortfall => 2,
            Scenario::BreakEven => 3,
            Scenario::Suite => 4,
        });
        out.extend(self.challenge);
        out.extend(self.fixture().as_bytes());
        out
    }
    pub fn approve(&self, key: &PrivateKey) -> Result<Vec<u8>> {
        key.sign_context(&self.transcript(), CONTEXT)
    }
    /// Stateless CLI primitive. Callers must enforce one fresh challenge per job.
    /// Returns regenerated records only. A signature is never parsed as a dataset.
    pub fn materialize(&self, pin: &PublicKey, signature: &[u8]) -> Result<String> {
        pin.verify_context(&self.transcript(), signature, CONTEXT)?;
        Ok(self.fixture())
    }
}
/// Prefer this single-use, verifier-owned request in applications.
/// A failed attempt also consumes the job. Pin and policy are set before approval.
pub struct Job<'a> {
    pin: &'a PublicKey,
    request: Request,
}
impl<'a> Job<'a> {
    pub fn start(pin: &'a PublicKey, environment: Environment, scenario: Scenario) -> Result<Self> {
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| Error::Entropy)?;
        Ok(Self {
            pin,
            request: Request::new(environment, scenario, nonce),
        })
    }
    pub fn request(&self) -> Request {
        self.request
    }
    pub fn admit(self, signature: &[u8]) -> Result<String> {
        self.request.materialize(self.pin, signature)
    }
}
/// Source-side check for an existing test fixture. No parsing, masking or logging.
/// This checks content only. Use Job::admit at the destination for provenance.
pub fn check(scenario: Scenario, candidate: &[u8]) -> Result<()> {
    let fixture = Request::new(Environment::Test, scenario, [0; 32]).fixture();
    if candidate != fixture.as_bytes() {
        return Err(Error::Data);
    }
    Ok(())
}

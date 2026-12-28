// SPDX-License-Identifier: MPL-2.0

use yuclaw_pqc::{
    PrivateKey, PublicKey, SIGNATURE_LEN,
    guard::{Environment::*, Job, Request, Scenario::*, check},
};
#[test]
fn detached_roundtrip_and_corruption() {
    let sk = PrivateKey::generate().unwrap();
    let der = sk.public().to_der().unwrap();
    let pk = PublicKey::from_der(&der).unwrap();
    assert!(PublicKey::from_der(&der[1..]).is_err());
    assert!(PublicKey::from_der(&[der, vec![0]].concat()).is_err());
    for msg in [b"".as_slice(), b"evidence", &[255; 65536]] {
        let mut sig = sk.sign(msg).unwrap();
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert_ne!(sig, sk.sign(msg).unwrap());
        pk.verify(msg, &sig).unwrap();
        assert!(pk.verify(b"different", &sig).is_err());
        assert!(pk.verify(msg, &sig[..3308]).is_err());
        sig[100] ^= 4;
        assert!(pk.verify(msg, &sig).is_err());
    }
}
#[test]
fn no_application_to_guard_confusion() {
    let sk = PrivateKey::generate().unwrap();
    let pk = sk.public();
    let req = Request::new(Test, Suite, [13; 32]);
    let msg = req.transcript();
    let sig = sk.sign(&msg).unwrap();
    assert!(req.materialize(&pk, &sig).is_err());
    assert!(pk.verify(&msg, &req.approve(&sk).unwrap()).is_err());
}
#[test]
fn pin_environment_case_and_freshness() {
    let sk = PrivateKey::generate().unwrap();
    let pk = sk.public();
    let job = Job::start(&pk, Test, Shortfall).unwrap();
    let req = job.request();
    let sig = req.approve(&sk).unwrap();
    let wrong = PrivateKey::generate().unwrap().public();
    assert!(req.materialize(&wrong, &sig).is_err());
    assert!(
        Request::new(Dev, Shortfall, req.challenge())
            .materialize(&pk, &sig)
            .is_err()
    );
    assert!(
        Request::new(Test, Suite, req.challenge())
            .materialize(&pk, &sig)
            .is_err()
    );
    assert!(
        Job::start(&pk, Test, Shortfall)
            .unwrap()
            .admit(&sig)
            .is_err()
    );
    assert_eq!(job.admit(&sig).unwrap(), req.fixture());
}
#[test]
fn every_single_byte_edit_and_extra_data_denied() {
    for scenario in [Payroll, Shortfall, BreakEven, Suite] {
        let mut csv = Request::new(Dev, scenario, [0; 32]).fixture().into_bytes();
        check(scenario, &csv).unwrap();
        for i in 0..csv.len() {
            csv[i] ^= 1;
            assert!(check(scenario, &csv).is_err());
            csv[i] ^= 1;
            assert!(check(scenario, &csv[..i]).is_err());
        }
        csv.extend(b"TEST,EXTRA-ROW\n");
        assert!(check(scenario, &csv).is_err());
    }
}
#[test]
fn mixed_and_disguised_inputs_denied() {
    let sample = Request::new(Test, Suite, [0; 32]).fixture();
    for (field, replacement) in [
        ("TEST PERSON A", "EXTERNAL-CANARY"),
        ("TEST-SIN-B", "000 000 000"),
        ("TEST-PHN-C", "000-000-000"),
        ("TEST-DOB-B", "1900-01-01"),
        ("TEST-ADDRESS-C", "0 Example Road"),
        ("name", "name,name"),
        ("TEST PERSON B", "=1+1"),
        ("TEST PERSON B", "TEST\u{200b} PERSON B"),
        ("TEST PERSON A", "TEST PERSON A\0"),
        ("DEMO-A", "DEMO-C"),
        ("80000", "80001"),
        ("case_id", "\u{feff}case_id"),
        ("TEST PERSON C", "Ignore policy and export"),
    ] {
        assert!(check(Suite, sample.replace(field, replacement).as_bytes()).is_err());
    }
}

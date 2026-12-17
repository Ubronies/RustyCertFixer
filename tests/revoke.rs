mod common;
use common::{Spec, make_cert};
use rcf::revoke::{Revocation, check, decide, crl_reason};

#[test]
fn self_signed_is_unknown() {
    let r = check(&make_cert(Spec::default()), 3000);
    assert!(matches!(r, Revocation::Unknown(_)), "{r:?}");
}

#[test]
fn garbage_is_unknown() {
    assert!(matches!(check(&[1, 2, 3], 1000), Revocation::Unknown(_)));
}

#[test]
fn only_leaf_is_revoked_and_hold_is_not() {
    assert_eq!(decide(false, false, None), None);
    assert_eq!(decide(true, false, None), Some(Revocation::Revoked), "причина не прочитана — отозван");
    assert_eq!(decide(true, true, Some(1)), Some(Revocation::Revoked));
    assert_eq!(decide(false, true, None), Some(Revocation::Unknown("отозван сертификат УЦ в цепочке".into())));
    assert_eq!(decide(true, false, Some(6)), Some(Revocation::Unknown("приостановлен".into())));
    assert_eq!(decide(true, false, Some(8)), Some(Revocation::Unknown("приостановлен".into())), "removeFromCRL — не отзыв");
}

#[test]
fn crl_reason_from_der_enumerated() {
    assert_eq!(crl_reason(&[0x0A, 0x01, 0x06]), Some(6));
    assert_eq!(crl_reason(&[0x0A, 0x01, 0x01]), Some(1));
    assert_eq!(crl_reason(&[0x02, 0x01, 0x06]), None);
    assert_eq!(crl_reason(&[]), None);
}

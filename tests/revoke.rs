mod common;
use common::{Spec, make_cert};
use rcf::revoke::{Revocation, check};

#[test]
fn self_signed_is_unknown() {
    let r = check(&make_cert(Spec::default()), 3000);
    assert!(matches!(r, Revocation::Unknown(_)), "{r:?}");
}

#[test]
fn garbage_is_unknown() {
    assert!(matches!(check(&[1, 2, 3], 1000), Revocation::Unknown(_)));
}

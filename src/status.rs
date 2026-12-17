//! Статус ключа по контейнеру.
use crate::cert::CertInfo;
use crate::container::Container;
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status { Valid, Soon, Expired, Revoked, Incomplete, Broken }

pub fn status(c: &Container, now: OffsetDateTime, soon_days: i64, revoked: bool) -> Status {
    let Some(cert) = &c.cert else { return Status::Broken };
    match cert_status(cert, now, soon_days, revoked) {
        Status::Expired => Status::Expired,
        _ if !c.complete => Status::Incomplete,
        s => s,
    }
}

/// Статус самого сертификата (без папки на K): истёк, отозван, скоро, действует.
pub fn cert_status(cert: &CertInfo, now: OffsetDateTime, soon_days: i64, revoked: bool) -> Status {
    let left = cert.expires() - now;
    if left.is_negative() { Status::Expired }
    else if revoked { Status::Revoked }
    else if left.whole_days() <= soon_days { Status::Soon }
    else { Status::Valid }
}

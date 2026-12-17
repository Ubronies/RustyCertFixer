//! Статус ключа по контейнеру.
use crate::container::Container;
use time::OffsetDateTime;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status { Valid, Soon, Expired, Revoked, Incomplete, Broken }

pub fn status(c: &Container, now: OffsetDateTime, soon_days: i64, revoked: bool) -> Status {
    let Some(cert) = &c.cert else { return Status::Broken };
    let left = cert.expires() - now;
    if left.is_negative() { Status::Expired }
    else if !c.complete { Status::Incomplete }
    else if revoked { Status::Revoked }
    else if left.whole_days() <= soon_days { Status::Soon }
    else { Status::Valid }
}

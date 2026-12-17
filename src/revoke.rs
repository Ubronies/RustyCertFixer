//! Проверка отзыва сертификата средствами Windows (CRL/OCSP).
use std::ptr::{null, null_mut};
use windows_sys::Win32::Security::Cryptography::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Revocation {
    Good,
    Revoked,
    Unknown(String),
}

/// CERT_CHAIN_PARA целиком (в windows-sys 0.59 структура усечена до двух полей).
#[repr(C)]
struct ChainPara {
    cb_size: u32,
    requested_usage: CERT_USAGE_MATCH,
    requested_issuance_policy: CERT_USAGE_MATCH,
    url_retrieval_timeout: u32,
    check_freshness: i32,
    freshness_time: u32,
    cache_resync: *const core::ffi::c_void,
    strong_sign_para: *const core::ffi::c_void,
    strong_sign_flags: u32,
}

/// Освобождает контексты на любом пути выхода.
struct Guard {
    cert: *const CERT_CONTEXT,
    chain: *const CERT_CHAIN_CONTEXT,
}
impl Drop for Guard {
    fn drop(&mut self) {
        // SAFETY: контексты созданы нами, каждый освобождается один раз
        unsafe {
            if !self.chain.is_null() { CertFreeCertificateChain(self.chain); }
            if !self.cert.is_null() { CertFreeCertificateContext(self.cert); }
        }
    }
}

fn unk(s: &str) -> Revocation { Revocation::Unknown(s.into()) }

/// Только отзыв: недоверенный корень (нет корней ГОСТ на ПК) отзывом не считается.
/// `timeout_ms` ограничивает всю цепочку целиком.
pub fn check(der: &[u8], timeout_ms: u32) -> Revocation {
    let mut g = Guard { cert: null(), chain: null() };
    // SAFETY: срез живёт весь вызов; контекст копирует данные
    g.cert = unsafe { CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, der.as_ptr(), der.len() as u32) };
    if g.cert.is_null() {
        return Revocation::Unknown(format!("сертификат не разобран (код {})", std::io::Error::last_os_error().raw_os_error().unwrap_or(0)));
    }
    // SAFETY: нулевая структура допустима: пустые usage/политики, нулевые указатели
    let mut para: ChainPara = unsafe { core::mem::zeroed() };
    para.cb_size = size_of::<ChainPara>() as u32;
    para.url_retrieval_timeout = timeout_ms;
    let flags = CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT;
    // SAFETY: para совместима по раскладке с CERT_CHAIN_PARA; cert жив; chain освободит Guard
    let ok = unsafe { CertGetCertificateChain(0, g.cert, null(), null_mut(), &para as *const _ as *const CERT_CHAIN_PARA, flags, null(), &mut g.chain as *mut _ as *mut *mut CERT_CHAIN_CONTEXT) };
    if ok == 0 || g.chain.is_null() {
        return Revocation::Unknown(format!("ошибка проверки (код {})", std::io::Error::last_os_error().raw_os_error().unwrap_or(0)));
    }
    // SAFETY: цепочка жива до Drop; rgpChain[0] — простая цепочка, элементы читаем только по cElement
    unsafe {
        let c = &*g.chain;
        let mut err = c.TrustStatus.dwErrorStatus;
        let mut lone = true; // один элемент = корень исключён из проверки, проверять нечего
        if c.cChain > 0 && !c.rgpChain.is_null() && !(*c.rgpChain).is_null() {
            let s = &**c.rgpChain;
            err |= s.TrustStatus.dwErrorStatus;
            lone = s.cElement < 2;
            for i in 0..s.cElement as usize {
                err |= (**s.rgpElement.add(i)).TrustStatus.dwErrorStatus;
            }
        }
        if err & CERT_TRUST_IS_REVOKED != 0 { return Revocation::Revoked; }
        if err & CERT_TRUST_IS_OFFLINE_REVOCATION != 0 { return unk("нет связи с CRL"); }
        if err & CERT_TRUST_IS_PARTIAL_CHAIN != 0 { return unk("неполная цепочка"); }
        if err & CERT_TRUST_REVOCATION_STATUS_UNKNOWN != 0 { return unk("статус отзыва неизвестен"); }
        if lone { return unk("статус отзыва неизвестен"); }
    }
    Revocation::Good
}

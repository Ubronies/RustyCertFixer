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

/// Отзыв по отметкам цепочки: отозван только сам сертификат (`leaf_revoked`); отозванный УЦ выше и
/// приостановка (certificateHold, причина 6; removeFromCRL, 8) — «не проверен», такое не удаляется. Причина не прочитана — отозван.
/// None — отзыва нет, решают остальные отметки.
pub fn decide(leaf_revoked: bool, chain_revoked: bool, reason: Option<u32>) -> Option<Revocation> {
    match (leaf_revoked, reason) {
        // 6 — certificateHold, 8 — removeFromCRL (приостановка снята): не отзыв
        (true, Some(6 | 8)) => Some(unk("приостановлен")),
        (true, _) => Some(Revocation::Revoked),
        (false, _) if chain_revoked => Some(unk("отозван сертификат УЦ в цепочке")),
        _ => None,
    }
}

/// Код причины из расширения CRL 2.5.29.21: DER ENUMERATED (0x0A, длина 1).
pub fn crl_reason(der: &[u8]) -> Option<u32> {
    match der { [0x0A, 0x01, n] => Some(*n as u32), _ => None }
}

/// Причина отзыва листа из записи CRL, если Windows её отдала.
/// SAFETY: `info` — null или указатель из живой цепочки.
unsafe fn leaf_reason(info: *const CERT_REVOCATION_INFO) -> Option<u32> {
    // SAFETY: каждый указатель проверяется на null, массив расширений читается по cExtension
    unsafe {
        let info = info.as_ref()?;
        if (info.cbSize as usize) < size_of::<CERT_REVOCATION_INFO>() { return None; }
        let entry = info.pCrlInfo.as_ref()?.pCrlEntry.as_ref()?;
        if entry.rgExtension.is_null() { return None; }
        (0..entry.cExtension as usize).map(|i| &*entry.rgExtension.add(i))
            .find(|e| !e.pszObjId.is_null() && core::ffi::CStr::from_ptr(e.pszObjId as *const _).to_bytes() == b"2.5.29.21")
            .and_then(|e| if e.Value.pbData.is_null() { None } else { crl_reason(core::slice::from_raw_parts(e.Value.pbData, e.Value.cbData as usize)) })
    }
}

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
        let (mut leaf_revoked, mut reason) = (false, None);
        if c.cChain > 0 && !c.rgpChain.is_null() && !(*c.rgpChain).is_null() {
            let s = &**c.rgpChain;
            err |= s.TrustStatus.dwErrorStatus;
            lone = s.cElement < 2;
            for i in 0..s.cElement as usize {
                let e = &**s.rgpElement.add(i);
                err |= e.TrustStatus.dwErrorStatus;
                // rgpElement[0] — сам сертификат
                if i == 0 && e.TrustStatus.dwErrorStatus & CERT_TRUST_IS_REVOKED != 0 {
                    leaf_revoked = true;
                    reason = leaf_reason(e.pRevocationInfo);
                }
            }
        }
        if let Some(r) = decide(leaf_revoked, err & CERT_TRUST_IS_REVOKED != 0, reason) { return r; }
        if err & CERT_TRUST_IS_OFFLINE_REVOCATION != 0 { return unk("нет связи с CRL"); }
        if err & CERT_TRUST_IS_PARTIAL_CHAIN != 0 { return unk("неполная цепочка"); }
        if err & CERT_TRUST_REVOCATION_STATUS_UNKNOWN != 0 { return unk("статус отзыва неизвестен"); }
        if lone { return unk("статус отзыва неизвестен"); }
    }
    Revocation::Good
}

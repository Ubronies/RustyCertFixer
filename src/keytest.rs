//! Проверка ключа: открываем закрытый ключ; ПИН спрашивает сам КриптоПро своим окном (мы его не видим и не храним).
use crate::winsys::wide;
use windows_sys::Win32::Security::Cryptography::*;

#[derive(Debug, PartialEq)]
pub enum KeyTest { Ok, WrongPin, Cancelled, Failed(String) }

const SCARD_W_WRONG_CHV: u32 = 0x8010006B;
const SCARD_W_CANCELLED_BY_USER: u32 = 0x8010006E;
const ERROR_CANCELLED: u32 = 1223;
const NTE_PERM: u32 = 0x80090010;
const NTE_BAD_KEYSET: u32 = 0x80090016;
const NTE_KEYSET_NOT_DEF: u32 = 0x80090019;

/// Чистое сопоставление кода ошибки результату.
pub fn map_error(code: u32) -> KeyTest {
    match code {
        NTE_BAD_KEYSET | NTE_KEYSET_NOT_DEF => KeyTest::Failed("контейнер не найден".into()),
        SCARD_W_WRONG_CHV => KeyTest::WrongPin,
        NTE_PERM => KeyTest::Failed("доступ запрещён (0x80090010)".into()),
        SCARD_W_CANCELLED_BY_USER | ERROR_CANCELLED => KeyTest::Cancelled,
        c => KeyTest::Failed(format!("{c:#010X}")),
    }
}

/// Открывает контейнер с флагами 0 — КриптоПро сам покажет окно ПИН-кода.
pub fn test_key(fqcn: &str, prov_type: u32) -> KeyTest {
    test_key_flags(fqcn, prov_type, 0)
}

/// Тесты вызывают только с `CRYPT_SILENT` и несуществующим контейнером: окон нет.
pub(crate) fn test_key_flags(fqcn: &str, prov_type: u32, flags: u32) -> KeyTest {
    let mut prov: usize = 0;
    // SAFETY: имя с нулём; провайдер по умолчанию для типа
    if unsafe { CryptAcquireContextW(&mut prov, wide(fqcn).as_ptr(), std::ptr::null(), prov_type, flags) } == 0 {
        return map_error(std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32);
    }
    let mut key: usize = 0;
    // SAFETY: prov открыт выше
    let mut ok = unsafe { CryptGetUserKey(prov, AT_KEYEXCHANGE, &mut key) } != 0;
    let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32; // первая ошибка важнее
    if !ok {
        // SAFETY: то же
        ok = unsafe { CryptGetUserKey(prov, AT_SIGNATURE, &mut key) } != 0;
    }
    // SAFETY: key и prov получены выше; ключ уничтожаем только при успехе
    unsafe {
        if ok { CryptDestroyKey(key); }
        CryptReleaseContext(prov, 0);
    }
    if ok { KeyTest::Ok } else { map_error(code) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_missing_container() {
        // CRYPT_SILENT только здесь: даже у несуществующего диска окон быть не должно
        let r = test_key_flags(r"\\.\FAT12_Z\rcf-no-such-container", 80, CRYPT_SILENT);
        assert!(matches!(r, KeyTest::Failed(_)), "{r:?}");
    }

    #[test]
    fn error_mapping() {
        assert_eq!(map_error(0x8010006B), KeyTest::WrongPin);
        assert_eq!(map_error(0x80090010), KeyTest::Failed("доступ запрещён (0x80090010)".into()));
        assert_eq!(map_error(0x8010006E), KeyTest::Cancelled);
        assert_eq!(map_error(1223), KeyTest::Cancelled);
        assert_eq!(map_error(0x80090016), KeyTest::Failed("контейнер не найден".into()));
        assert_eq!(map_error(0x80090019), KeyTest::Failed("контейнер не найден".into()));
        assert_eq!(map_error(5), KeyTest::Failed("0x00000005".into()));
    }
}

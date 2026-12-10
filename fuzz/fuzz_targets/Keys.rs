#![no_main]

//! Фаззинг ключевых файлов `datadir` (`src/bin/common/keys.rs`) и
//! wire-формата `router.keys` ([`uu_i2p::I2PPrivateKeys`]).
//!
//! libfuzzer подаёт произвольные байты; проверяются инварианты формата,
//! а не только отсутствие паник:
//!
//! - `ntcp2.keys`/`ssu2.keys` разбираются **только** при длине ровно
//!   80/96 байт, иначе — `Error::Length`;
//! - `parse` → `to_bytes` возвращает исходные байты (нет потерь и
//!   перестановок полей);
//! - повторный `parse(to_bytes())` даёт тот же ключ;
//! - `router.keys` и `destination.keys` используют один формат
//!   [`uu_i2p::I2PPrivateKeys`]: если буфер разобрался, то каноническая
//!   пере-сериализация (`to_buffer`) снова разбирается и стабильна —
//!   хвостовой мусор не меняет личность, вложенных паник нет;
//! - `Debug` ключей не выводит приватную часть.

#[path = "../../src/bin/common/keys.rs"]
mod keys;

use libfuzzer_sys::fuzz_target;
use uu_i2p::I2PPrivateKeys;

fuzz_target!(|data: &[u8]| {
    match keys::Ntcp2Keys::parse(data) {
        Ok(key) => {
            assert_eq!(data.len(), keys::NTCP2_KEYS_LEN);
            let bytes = key.to_bytes();
            assert_eq!(bytes.as_slice(), data);
            let again = keys::Ntcp2Keys::parse(&bytes).expect("повторный разбор");
            assert_eq!(again, key);
            assert!(!format!("{key:?}").contains("private\": ["));
        }
        Err(error) => {
            assert_ne!(data.len(), keys::NTCP2_KEYS_LEN);
            assert!(matches!(error, keys::Error::Length { .. }));
        }
    }

    match keys::Ssu2Keys::parse(data) {
        Ok(key) => {
            assert_eq!(data.len(), keys::SSU2_KEYS_LEN);
            let bytes = key.to_bytes();
            assert_eq!(bytes.as_slice(), data);
            let again = keys::Ssu2Keys::parse(&bytes).expect("повторный разбор");
            assert_eq!(again, key);
        }
        Err(error) => {
            assert_ne!(data.len(), keys::SSU2_KEYS_LEN);
            assert!(matches!(error, keys::Error::Length { .. }));
        }
    }

    if let Ok(router) = I2PPrivateKeys::from_buffer(data) {
        let canonical = router.to_buffer().expect("каноническая запись");
        let reparsed = I2PPrivateKeys::from_buffer(&canonical).expect("пере-разбор");
        assert_eq!(reparsed.to_buffer().expect("повторная запись"), canonical);
    }
});

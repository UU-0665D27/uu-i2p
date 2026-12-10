//! SU3-контейнер reseed'а: разбор заголовка и проверка подписи.
//!
//! Повторяет `Reseeder::ProcessSU3Stream` (`libi2pd/Reseed.cpp:213-336`):
//! формат — `I2Psu3`, номер версии формата, тип и длина подписи, длина
//! версии, длина `signerID`, длина содержимого, тип файла (zip) и тип
//! содержимого (reseed data, `0x03`).
//!
//! ## Что проверяется
//!
//! - магическое число `I2Psu3` + нулевой седьмой байт (`strcmp` в i2pd
//!   сравнивает ровно 7 байт);
//! - `content_length` не больше [`MAX_RESEED_CONTENT_LENGTH`] (128 МБ);
//! - тип файла `0x00` (zip) и тип содержимого `0x03` (reseed);
//! - подпись только `RSA-SHA512-4096`, как в i2pd: сырое
//!   `RSA`-возведение в степень с `e = 65537`, digest `SHA-512` от
//!   заголовка + `signerID` + содержимого, сравнение — по правому краю
//!   (`Reseed.cpp:277-306`). Это нестандартный padding SU3, поэтому
//!   `RSA_verify` из OpenSSL/`ring` не подходит.
//!
//! ## Швы
//!
//! Разбор и проверка — чистые функции над байтами: ни I/O, ни времени,
//! ни глобального состояния. Поэтому вход целиком подаётся либфаззеру
//! (`fuzz/fuzz_targets/Su3.rs`).
//!
//! I/O (скачивание, чтение файла) и вставка `RouterInfo` в netDb живут
//! в [`crate::reseed`].

use crate::signature::SigningKeyType;
use num_bigint::BigUint;
use num_traits::Zero;
use sha2::{Digest, Sha512};
use std::fmt;

/// Магическое число SU3 без завершающего нуля.
pub const SU3_MAGIC: &[u8; 6] = b"I2Psu3";

/// Полная длина магического поля (`I2Psu3` + нулевой байт).
pub const SU3_MAGIC_LEN: usize = 7;

/// Длина заголовка SU3 до `version` включительно, байт.
///
/// 7 (magic) + 1 (format version) + 2 (signature type) +
/// 2 (signature length) + 1 (unused) + 1 (version length) +
/// 1 (unused) + 1 (signer id length) + 8 (content length) +
/// 1 (unused) + 1 (file type) + 1 (unused) + 1 (content type) +
/// 12 (unused) = 40.
pub const SU3_HEADER_LEN: usize = 40;

/// Верхняя граница содержимого SU3 (`MAX_RESEED_CONTENT_LENGTH`,
/// `Reseed.cpp:39`): 128 МБ.
pub const MAX_RESEED_CONTENT_LENGTH: usize = 128 * 1024 * 1024;

/// `SigningKeyType` для SU3-подписи reseed'а
/// (`SIGNING_KEY_TYPE_RSA_SHA512_4096`, `Identity.h`).
pub const SU3_SIGNATURE_TYPE: SigningKeyType = SigningKeyType::RsaSha512_4096;

/// Длина digest'а `SHA-512`.
pub const SHA512_DIGEST_LENGTH: usize = 64;

/// Тип файла «zip» (`fileType`, `Reseed.cpp:248`).
pub const SU3_FILE_TYPE_ZIP: u8 = 0x00;

/// Тип содержимого «reseed data» (`contentType`, `Reseed.cpp:257`).
pub const SU3_CONTENT_TYPE_RESEED: u8 = 0x03;

/// `e` RSA-подписи (`i2p::crypto::GetRSAE ()`, `Crypto.cpp:143-146`).
pub const RSA_EXPONENT: u32 = 65537;

/// Ошибка разбора SU3.
///
/// Значения повторяют ветки лога `Reseeder::ProcessSU3Stream`, чтобы
/// вызывающий код писал те же сообщения, что i2pd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Su3Error {
    /// Первые 7 байт — не `I2Psu3\0`.
    UnexpectedMagic,
    /// `content_length` больше [`MAX_RESEED_CONTENT_LENGTH`].
    ContentTooLarge {
        /// Заявленная длина.
        length: u64,
    },
    /// `fileType != 0` (`Reseed.cpp:249-252`).
    UnsupportedFileType(u8),
    /// `contentType != 3` (`Reseed.cpp:249-252`).
    UnexpectedContentType(u8),
    /// Заголовок или его продолжение обрезаны.
    Truncated {
        /// Сколько байт нужно.
        expected: usize,
        /// Сколько есть.
        got: usize,
    },
}

impl fmt::Display for Su3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedMagic => f.write_str("unexpected SU3 magic number"),
            Self::ContentTooLarge { length } => {
                write!(f, "SU3 content length too large: {length}")
            }
            Self::UnsupportedFileType(t) => write!(f, "can't handle file type {t}"),
            Self::UnexpectedContentType(t) => write!(f, "unexpected content type {t}"),
            Self::Truncated { expected, got } => {
                write!(f, "truncated SU3: need {expected} bytes, got {got}")
            }
        }
    }
}

impl std::error::Error for Su3Error {}

/// Разобранный SU3-контейнер.
///
/// Все срезы указывают внутрь исходного буфера — копий нет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Su3<'a> {
    /// `su3FileFormatVersion` — i2pd его не проверяет
    /// (`Reseed.cpp:224`, `seekg`).
    pub format_version: u8,
    /// `signatureType` (`SigningKeyType::as_u16`).
    pub signature_type: u16,
    /// `signatureLength` из заголовка.
    pub signature_length: u16,
    /// `versionLength`.
    pub version_length: u8,
    /// `signerIDLength`.
    pub signer_id_length: u8,
    /// `contentLength` — заявленная длина содержимого.
    pub content_length: u64,
    /// `fileType` (для reseed'а — 0).
    pub file_type: u8,
    /// `contentType` (для reseed'а — 3).
    pub content_type: u8,
    /// Версия контейнера (обычно `0.1`).
    pub version: &'a [u8],
    /// `signerID` — CN сертификата, которым подписан SU3.
    pub signer_id: &'a [u8],
    /// Подпись (сырое RSA-значение).
    pub signature: &'a [u8],
    /// Содержимое (zip-поток); может быть короче `content_length`,
    /// если файл/ответ обрезан — как `std::istream` в i2pd.
    pub content: &'a [u8],
    /// Байты, которые входят в подписываемые данные перед содержимым:
    /// заголовок + версия + `signerID`.
    pub signed_prefix: &'a [u8],
    /// Содержимое влезло в буфер целиком.
    pub content_complete: bool,
}

impl Su3<'_> {
    /// Подпись соответствует содержимому и открытому ключу `modulus`
    /// (512-байтовый `n`, `e = 65537`).
    ///
    /// Повторяет `Reseed.cpp:277-306`: digest `SHA-512` считается от
    /// `signed_prefix || content`, подпись возводится в `e` по модулю
    /// `n`, результат сравнивается по правому краю с digest'ом.
    /// Нестандартный padding SU3 — поэтому обычный `RSA_verify` не
    /// используется.
    #[must_use]
    pub fn verify_rsa_sha512(&self, modulus: &[u8]) -> bool {
        if self.signature_type != SU3_SIGNATURE_TYPE.as_u16()
            || self.signature.len() < SHA512_DIGEST_LENGTH
            || !self.content_complete
        {
            return false;
        }
        let modulus = BigUint::from_bytes_be(modulus);
        if modulus.is_zero() {
            return false;
        }
        let mut hasher = Sha512::new();
        hasher.update(self.signed_prefix);
        hasher.update(self.content);
        let digest = hasher.finalize();
        let signature = BigUint::from_bytes_be(self.signature);
        let exponent = BigUint::from(RSA_EXPONENT);
        let recovered = signature.modpow(&exponent, &modulus).to_bytes_be();
        // `bn2buf (s, enSigBuf, signatureLength)`: результат
        // выравнивается по правому краю буфера длины signatureLength.
        // Если модуль больше подписи (некорректный SU3), i2pd пишет за
        // границу буфера; сравниваемый «хвост» при этом тот же, что и
        // у младших байт результата.
        let mut padded = vec![0u8; self.signature.len()];
        let common = recovered.len().min(padded.len());
        let dst_start = padded.len() - common;
        let src_start = recovered.len() - common;
        padded[dst_start..].copy_from_slice(&recovered[src_start..]);
        padded[padded.len() - SHA512_DIGEST_LENGTH..] == digest[..]
    }
}

/// Разбирает SU3 из буфера.
///
/// # Errors
///
/// - [`Su3Error::UnexpectedMagic`] — не `I2Psu3\0`;
/// - [`Su3Error::Truncated`] — заголовок, версия, `signerID` или
///   подпись обрезаны (содержимое может быть короче заявленного —
///   это не ошибка разбора, см. [`Su3::content_complete`]);
/// - [`Su3Error::ContentTooLarge`] — `content_length` больше 128 МБ;
/// - [`Su3Error::UnsupportedFileType`] / [`Su3Error::UnexpectedContentType`].
pub fn parse(buf: &[u8]) -> Result<Su3<'_>, Su3Error> {
    if buf.len() < SU3_MAGIC_LEN
        || buf[..SU3_MAGIC.len()] != SU3_MAGIC[..]
        || buf[SU3_MAGIC.len()] != 0
    {
        return Err(Su3Error::UnexpectedMagic);
    }
    let mut cursor = Cursor::new(buf, SU3_MAGIC_LEN);
    let format_version = cursor.read_u8()?;
    let signature_type = cursor.read_u16_be()?;
    let signature_length = cursor.read_u16_be()?;
    cursor.skip(1)?; // unused
    let version_length = cursor.read_u8()?;
    cursor.skip(1)?; // unused
    let signer_id_length = cursor.read_u8()?;
    let content_length = cursor.read_u64_be()?;
    if content_length > MAX_RESEED_CONTENT_LENGTH as u64 {
        return Err(Su3Error::ContentTooLarge {
            length: content_length,
        });
    }
    cursor.skip(1)?; // unused
    let file_type = cursor.read_u8()?;
    if file_type != SU3_FILE_TYPE_ZIP {
        return Err(Su3Error::UnsupportedFileType(file_type));
    }
    cursor.skip(1)?; // unused
    let content_type = cursor.read_u8()?;
    if content_type != SU3_CONTENT_TYPE_RESEED {
        return Err(Su3Error::UnexpectedContentType(content_type));
    }
    cursor.skip(12)?; // unused

    let version = cursor.read_bytes(usize::from(version_length))?;
    let signer_id = cursor.read_bytes(usize::from(signer_id_length))?;
    let signed_prefix = &buf[..cursor.pos];
    let signature = cursor.read_bytes(usize::from(signature_length))?;

    // Содержимое может быть обрезано: `std::istream` в i2pd просто
    // дочитает до EOF, а `ProcessZIPStream` вернёт то, что успел
    // разобрать. Ошибкой это становится только при `reseed.verify`.
    let declared = usize::try_from(content_length).unwrap_or(usize::MAX);
    let available = buf.len().saturating_sub(cursor.pos);
    let take = declared.min(available);
    let content = &buf[cursor.pos..cursor.pos + take];

    Ok(Su3 {
        format_version,
        signature_type,
        signature_length,
        version_length,
        signer_id_length,
        content_length,
        file_type,
        content_type,
        version,
        signer_id,
        signature,
        content,
        signed_prefix,
        content_complete: take == declared,
    })
}

/// Курсор с «липкой» ошибкой, как failbit у `std::istream`.
struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(buf: &'a [u8], pos: usize) -> Self {
        Self { buf, pos }
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], Su3Error> {
        let end = self.pos.checked_add(len).ok_or(Su3Error::Truncated {
            expected: usize::MAX,
            got: self.buf.len(),
        })?;
        if end > self.buf.len() {
            return Err(Su3Error::Truncated {
                expected: end,
                got: self.buf.len(),
            });
        }
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    fn read_u8(&mut self) -> Result<u8, Su3Error> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16_be(&mut self) -> Result<u16, Su3Error> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u64_be(&mut self) -> Result<u64, Su3Error> {
        let b = self.read_bytes(8)?;
        let mut v = [0u8; 8];
        v.copy_from_slice(b);
        Ok(u64::from_be_bytes(v))
    }

    fn skip(&mut self, len: usize) -> Result<(), Su3Error> {
        self.read_bytes(len).map(|_| ())
    }
}

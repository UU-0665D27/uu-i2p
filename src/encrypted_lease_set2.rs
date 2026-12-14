//! `EncryptedLeaseSet2` (store type 5): внешний слой без расшифровки.
//!
//! В i2pd это второй конструктор [`LeaseSet2`], который вызывает
//! `LeaseSet2::ReadFromBufferEncrypted` (`LeaseSet.cpp:495-616`). Слой 2
//! (внутренний `LeaseSet2`) лежит в ciphertext'е и расшифровывается
//! ключом destination'а, но **флудфиллу** этот ключ неизвестен:
//! `NetDb::AddLeaseSet2` создаёт объект с `key == nullptr`
//! (`NetDb.cpp:405`), и i2pd в этом случае проверяет только внешний слой
//! — blinded-ключ, `published`/`expires`/`flags`, offline-подпись,
//! ciphertext и подпись, — а затем урезает буфер до
//! `offset + signature_len` (`SetBufferLen`, `LeaseSet.cpp:610-615`).
//! Здесь повторяется ровно это; Layer 2 не разбирается.
//!
//! # Швы
//!
//! - [`EncryptedLeaseSet2::from_buffer`] — разбор без I/O и времени,
//!   кроме явно переданного `now_s` для offline-блока;
//! - [`EncryptedLeaseSet2::verify`] — проверка внешней подписи по
//!   исходным байтам (как у [`crate::lease_set2::LeaseSet2`]);
//! - [`EncryptedLeaseSet2::buffer_len`] — сколько байт i2pd оставляет в
//!   буфере (`GetBufferLen`); хвост после подписи отбрасывается.
//!
//! # Что не так, как «по спецификации»
//!
//! - длина `outerCiphertext` не проверяется: подписанный объект с
//!   `lenOuterCiphertext = 0` i2pd считает валидным (см. запись 50 в
//!   `notes/i2pd-bugs.md`); у нас так же — это не наша валидация;
//! - флаги `UNPUBLISHED_LEASESET`/`PUBLISHED_ENCRYPTED` в этом слое не
//!   читаются: `IsPublic()` остаётся `true`, поэтому `NetDb::AddLeaseSet2`
//!   хранит тип 5 как публичный (`LeaseSet.h:194`).

use crate::endian::{read_u16_be, read_u32_be};
use crate::error::{I2PError, Result};
use crate::lease_set2::{LEASESET2_FLAG_OFFLINE_KEYS, NETDB_STORE_TYPE_ENCRYPTED_LEASESET2};
use crate::numeric::{narrow, tags};
use crate::offline_signature::{TransientVerifier, parse_offline_signature};
use crate::signature::SigningKeyType;

/// Внешний слой `EncryptedLeaseSet2` (тип 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedLeaseSet2 {
    blinded_key_type: SigningKeyType,
    blinded_public_key: Vec<u8>,
    published_timestamp: u32,
    expires: u16,
    flags: u16,
    /// Сырой блок offline-подписи: `expires | key_type | pubkey |
    /// signature`, как в wire-формате.
    offline: Option<Vec<u8>>,
    /// Transient-ключ из offline-блока (если флаг выставлен).
    transient: Option<TransientVerifier>,
    outer_ciphertext: Vec<u8>,
    signature: Vec<u8>,
    /// Сколько байт тела покрыто подписью (до неё).
    signed_len: usize,
}

impl EncryptedLeaseSet2 {
    /// Разбирает внешний слой `EncryptedLeaseSet2`.
    ///
    /// `buf` начинается сразу с blinded signature type (2 байта), без
    /// store type: в `DatabaseStore` store type лежит отдельным полем
    /// перед payload'ом.
    ///
    /// # Errors
    ///
    /// - [`I2PError::InvalidLength`] — буфер короче, чем требует
    ///   структура (проверки повторяют `LeaseSet.cpp:495-535`,
    ///   включая строгие `offset + N >= len`);
    /// - [`I2PError::UnknownSigningKeyType`] — blinded-тип не описан;
    /// - [`I2PError::Unsupported`] — blinded-тип не реализован (у нас
    ///   только EdDSA/RedDSA, `verify_signing_key`);
    /// - [`I2PError::NumericRange`] — `published + expires` не влезает в
    ///   `u32` (в i2pd `LeaseSet.cpp:514` сумма заворачивается по модулю
    ///   2^32, запись 48 в `notes/i2pd-bugs.md`);
    /// - [`I2PError::Malformed`] — offline-подпись просрочена или не
    ///   сходится.
    pub fn from_buffer(buf: &[u8], now_s: u64) -> Result<Self> {
        Self::parse(buf, Some(now_s))
    }

    /// Разбирает объект, который уже был принят и проверен раньше.
    ///
    /// Как у [`crate::lease_set2::LeaseSet2::from_cached_buffer`]: срок
    /// offline-блока не сверяется с текущим временем.
    ///
    /// # Errors
    ///
    /// Как у [`Self::from_buffer`], кроме просроченной offline-подписи.
    pub fn from_cached_buffer(buf: &[u8]) -> Result<Self> {
        Self::parse(buf, None)
    }

    fn parse(buf: &[u8], now_s: Option<u64>) -> Result<Self> {
        // i2pd: `if (len < 2) return;`
        if buf.len() < 2 {
            return Err(I2PError::InvalidLength {
                expected: 2,
                got: buf.len(),
            });
        }
        let blinded_key_type = SigningKeyType::from_u16(read_u16_be(&buf[0..2]))?;
        if !blinded_key_type.is_blindable() {
            return Err(I2PError::Unsupported(
                "encrypted leaseset2: unsupported blinded signing key type",
            ));
        }
        let blinded_key_len = blinded_key_type
            .public_key_len()
            .ok_or(I2PError::Unsupported(
                "encrypted leaseset2: unsupported blinded signing key type",
            ))?;
        let mut offset = 2;
        // i2pd: `if (offset + blindedKeyLen >= len) return;` — строгое
        // `>=`, то есть требует хотя бы один байт после ключа.
        if buf.len().saturating_sub(offset) <= blinded_key_len {
            return Err(I2PError::InvalidLength {
                expected: offset + blinded_key_len + 1,
                got: buf.len(),
            });
        }
        let blinded_public_key = buf[offset..offset + blinded_key_len].to_vec();
        offset += blinded_key_len;

        // i2pd: `if (offset + 8 >= len) return;`
        if buf.len().saturating_sub(offset) <= 8 {
            return Err(I2PError::InvalidLength {
                expected: offset + 9,
                got: buf.len(),
            });
        }
        let published_timestamp = read_u32_be(&buf[offset..offset + 4]);
        let expires = read_u16_be(&buf[offset + 4..offset + 6]);
        offset += 6;
        // i2pd `LeaseSet.cpp:514`: та же сумма, что у типа 3 (`:338`),
        // считается в 32-битном беззнаковом типе и заворачивается.
        narrow::<u32, _>(
            tags::ENCRYPTED_LEASESET2_PUBLISHED_PLUS_EXPIRES,
            u64::from(published_timestamp) + u64::from(expires),
        )?;
        let flags = read_u16_be(&buf[offset..offset + 2]);
        offset += 2;

        let blinded = TransientVerifier::new(blinded_key_type, blinded_public_key.clone());
        let mut offline = None;
        let mut transient = None;
        if flags & LEASESET2_FLAG_OFFLINE_KEYS != 0 {
            // i2pd: `ProcessOfflineSignature (blindedVerifier, ...)` —
            // авторизация проверяется blinded-ключом, а не identity.
            let Some((verifier, next)) = parse_offline_signature(&blinded, buf, offset, now_s)?
            else {
                return Err(I2PError::Malformed(
                    "encrypted leaseset2: offline signature failed",
                ));
            };
            offline = Some(buf[offset..next].to_vec());
            transient = Some(verifier);
            offset = next;
        }

        // i2pd: `if (offset + 2 > len) return;`
        if buf.len().saturating_sub(offset) < 2 {
            return Err(I2PError::InvalidLength {
                expected: offset + 2,
                got: buf.len(),
            });
        }
        let outer_len = usize::from(read_u16_be(&buf[offset..offset + 2]));
        offset += 2;
        // i2pd не сверяет `offset + lenOuterCiphertext` с `len`: он
        // уходит за конец, и объект отвергает уже `VerifySignature`
        // (`LeaseSet.cpp:385`). Проверяем здесь, чтобы не резать
        // буфер за границей; результат тот же — объект невалиден.
        if buf.len().saturating_sub(offset) < outer_len {
            return Err(I2PError::InvalidLength {
                expected: offset + outer_len,
                got: buf.len(),
            });
        }
        let outer_ciphertext = buf[offset..offset + outer_len].to_vec();
        offset += outer_len;

        let sig_len = match &transient {
            Some(verifier) => verifier.signature_len()?,
            None => blinded_key_type
                .signature_len()
                .ok_or(I2PError::Unsupported(
                    "encrypted leaseset2: unsupported blinded signing key type",
                ))?,
        };
        if buf.len().saturating_sub(offset) < sig_len {
            return Err(I2PError::InvalidLength {
                expected: offset + sig_len,
                got: buf.len(),
            });
        }
        let signature = buf[offset..offset + sig_len].to_vec();

        Ok(Self {
            blinded_key_type,
            blinded_public_key,
            published_timestamp,
            expires,
            flags,
            offline,
            transient,
            outer_ciphertext,
            signature,
            signed_len: offset,
        })
    }

    /// Проверяет внешнюю подпись по исходным байтам.
    ///
    /// `buf` — исходное тело (то же, что подавалось в
    /// [`Self::from_buffer`]). Подпись покрывает `store_type (5) || тело
    /// до signature` — i2pd `VerifySignature` подставляет байт store
    /// type перед буфером (`LeaseSet.cpp:383-395`).
    ///
    /// # Errors
    ///
    /// - [`I2PError::InvalidLength`], если `buf` короче подписанной
    ///   части;
    /// - [`I2PError::Unsupported`] — тип подписи не реализован;
    /// - [`I2PError::Malformed`] — подпись не сходится.
    pub fn verify(&self, buf: &[u8]) -> Result<()> {
        if buf.len() < self.signed_len {
            return Err(I2PError::InvalidLength {
                expected: self.signed_len,
                got: buf.len(),
            });
        }
        let mut signed = Vec::with_capacity(self.signed_len + 1);
        signed.push(NETDB_STORE_TYPE_ENCRYPTED_LEASESET2);
        signed.extend_from_slice(&buf[..self.signed_len]);
        // Для blinded-ключа используем тот же верификатор, что и для
        // transient: оба — «тип подписи + публичный ключ».
        let verifier = self.transient.clone().unwrap_or_else(|| {
            TransientVerifier::new(self.blinded_key_type, self.blinded_public_key.clone())
        });
        verifier.verify(&signed, &self.signature)
    }

    /// Сколько байт i2pd оставляет в буфере (`GetBufferLen`).
    ///
    /// Всё после подписи отбрасывается: `SetBufferLen (offset)`
    /// (`LeaseSet.cpp:610-615`), и именно эти байты i2pd отдаёт на
    /// `DatabaseLookup` (`CreateDatabaseStoreMsg`).
    #[must_use]
    pub const fn buffer_len(&self) -> usize {
        self.signed_len + self.signature.len()
    }

    /// Blinded signature type из заголовка.
    #[must_use]
    pub const fn blinded_key_type(&self) -> SigningKeyType {
        self.blinded_key_type
    }

    /// Blinded public key.
    #[must_use]
    pub fn blinded_public_key(&self) -> &[u8] {
        &self.blinded_public_key
    }

    /// Время публикации (секунды since epoch).
    #[must_use]
    pub const fn published_timestamp(&self) -> u32 {
        self.published_timestamp
    }

    /// `expires` из заголовка (секунды).
    #[must_use]
    pub const fn expires(&self) -> u16 {
        self.expires
    }

    /// Абсолютное время истечения (`(published + expires) * 1000`).
    ///
    /// У разобранного объекта сумма уже проверена [`Self::from_buffer`]
    /// на влезание в `u32`, поэтому расчёт совпадает с i2pd; заворот
    /// (`LeaseSet.cpp:514`) до объекта не доходит — `NumericRange`.
    #[must_use]
    pub const fn expiration_time_ms(&self) -> u64 {
        (self.published_timestamp as u64 + self.expires as u64) * 1000
    }

    /// Флаги из заголовка.
    #[must_use]
    pub const fn flags(&self) -> u16 {
        self.flags
    }

    /// Подписан ли объект offline (transient) ключом.
    #[must_use]
    pub const fn is_offline_signed(&self) -> bool {
        self.transient.is_some()
    }

    /// Transient-ключ из offline-блока.
    #[must_use]
    pub const fn transient(&self) -> Option<&TransientVerifier> {
        self.transient.as_ref()
    }

    /// Сырой блок offline-подписи, если он есть.
    #[must_use]
    pub fn offline(&self) -> Option<&[u8]> {
        self.offline.as_deref()
    }

    /// Внешний ciphertext (слой 1; без расшифровки).
    #[must_use]
    pub fn outer_ciphertext(&self) -> &[u8] {
        &self.outer_ciphertext
    }

    /// Внешняя подпись.
    #[must_use]
    pub fn signature(&self) -> &[u8] {
        &self.signature
    }
}

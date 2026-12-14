//! Offline-подпись I2P: transient-ключ, которым подписан объект вместо
//! долговременного ключа identity.
//!
//! Формат блока (i2pd `ProcessOfflineSignature`,
//! `libi2pd/LeaseSet.h:204-220`):
//!
//! ```text
//!   expires(4 BE, секунды) | key_type(2 BE) | public_key(key_len) | signature
//! ```
//!
//! Подпись `signature` проверяется **долговременным** ключом identity над
//! `expires | key_type | public_key`; дальше сам объект проверяется уже
//! transient-ключом. Срок `expires` сверяется с текущим временем: i2pd
//! считает просроченную offline-подпись отказом, а не «нет подписи».
//!
//! Модуль общий для всех объектов, где встречается offline-подпись:
//! streaming (опции пакета), `LeaseSet2` (флаг `OFFLINE_KEYS`),
//! `EncryptedLeaseSet2` (внешний слой).

use crate::endian::{read_u16_be, read_u32_be};
use crate::error::{I2PError, Result};
use crate::identity::{IdentityEx, verify_signing_key};
use crate::signature::SigningKeyType;

/// Верификатор transient-ключа из offline-подписи.
///
/// В i2pd это `std::shared_ptr<i2p::crypto::Verifier>`, который создаёт
/// `ProcessOfflineSignature` и который проверяет подпись самого объекта
/// вместо identity destination'а.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransientVerifier {
    key_type: SigningKeyType,
    public_key: Vec<u8>,
}

impl TransientVerifier {
    /// Создаёт верификатор из типа и публичного ключа.
    ///
    /// Тип не проверяется: проверка выполняется в
    /// [`parse_offline_signature`] до создания.
    #[must_use]
    pub const fn new(key_type: SigningKeyType, public_key: Vec<u8>) -> Self {
        Self {
            key_type,
            public_key,
        }
    }

    /// Тип ключа offline-подписи.
    #[must_use]
    pub const fn key_type(&self) -> SigningKeyType {
        self.key_type
    }

    /// Публичный ключ transient-подписи.
    #[must_use]
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Длина публичного ключа.
    #[must_use]
    pub const fn public_key_len(&self) -> usize {
        self.public_key.len()
    }

    /// Длина подписи этого типа.
    ///
    /// # Errors
    ///
    /// [`I2PError::Unsupported`], если тип подписи не описан.
    pub fn signature_len(&self) -> Result<usize> {
        self.key_type.signature_len().ok_or(I2PError::Unsupported(
            "offline signature: unsupported transient signing key type",
        ))
    }

    /// Проверяет подпись объекта transient-ключом.
    ///
    /// # Errors
    ///
    /// См. [`verify_signing_key`].
    pub fn verify(&self, buf: &[u8], signature: &[u8]) -> Result<()> {
        verify_signing_key(self.key_type, &self.public_key, buf, signature)
    }
}

/// Верификатор, которым проверяется авторизация transient-ключа.
///
/// В i2pd `ProcessOfflineSignature` — шаблон над `Verifier`: для
/// обычного объекта это долговременный ключ identity, для внешнего слоя
/// `EncryptedLeaseSet2` — blinded-ключ.
pub trait OfflineSignatureVerifier {
    /// Длина подписи этого верификатора.
    ///
    /// # Errors
    ///
    /// [`I2PError::Unsupported`], если тип подписи не описан.
    fn offline_signature_len(&self) -> Result<usize>;

    /// Проверяет подпись `signature` над `buf`.
    ///
    /// # Errors
    ///
    /// Ошибки проверки подписи.
    fn verify_offline_signed(&self, buf: &[u8], signature: &[u8]) -> Result<()>;
}

impl OfflineSignatureVerifier for IdentityEx {
    fn offline_signature_len(&self) -> Result<usize> {
        self.signature_len()
    }

    fn verify_offline_signed(&self, buf: &[u8], signature: &[u8]) -> Result<()> {
        self.verify(buf, signature)
    }
}

impl OfflineSignatureVerifier for TransientVerifier {
    fn offline_signature_len(&self) -> Result<usize> {
        self.signature_len()
    }

    fn verify_offline_signed(&self, buf: &[u8], signature: &[u8]) -> Result<()> {
        verify_signing_key(self.key_type, &self.public_key, buf, signature)
    }
}

/// Разбирает и проверяет offline-подпись.
///
/// Повторяет `ProcessOfflineSignature` (`LeaseSet.h:204-220`):
///
/// - `expires` в прошлом → `None` (i2pd: `nullptr`);
/// - неизвестный тип ключа или не хватает байт → `None`;
/// - подпись авторизации не сходится → `None`;
/// - иначе — [`TransientVerifier`] и offset за блоком.
///
/// `offset` указывает на `expires`, как у i2pd (`offset` уже сдвинут за
/// флаги/заголовок). В отличие от i2pd, ошибки типов подписи, которые
/// мы ещё не реализовали, поднимаются как [`I2PError::Unsupported`], а
/// не глушатся.
///
/// `now_s = None` — срок не сверяется. Это нужно только при повторном
/// разборе уже принятого объекта: i2pd держит разобранный `LeaseSet2` и
/// `ProcessOfflineSignature` на нём больше не вызывает, поэтому
/// истечение блока offline-подписи не делает ранее валидный объект
/// невалидным (`LeaseSet.cpp:343-348`).
///
/// # Errors
///
/// - [`I2PError::Unsupported`] — тип transient-подписи не реализован;
/// - ошибки [`OfflineSignatureVerifier::offline_signature_len`].
pub fn parse_offline_signature<V: OfflineSignatureVerifier + ?Sized>(
    verifier: &V,
    buf: &[u8],
    mut offset: usize,
    now_s: Option<u64>,
) -> Result<Option<(TransientVerifier, usize)>> {
    // i2pd: `if (offset + 6 >= len) return nullptr;`
    if buf.len().saturating_sub(offset) < 7 {
        return Ok(None);
    }
    let signed_start = offset;
    let expires = u64::from(read_u32_be(&buf[offset..offset + 4]));
    if now_s.is_some_and(|now_s| expires < now_s) {
        return Ok(None);
    }
    let Ok(key_type) = SigningKeyType::from_u16(read_u16_be(&buf[offset + 4..offset + 6])) else {
        return Ok(None);
    };
    let Some(key_len) = key_type.public_key_len() else {
        return Ok(None);
    };
    if !matches!(
        key_type,
        SigningKeyType::EdDsaSha512Ed25519 | SigningKeyType::RedDsaSha512Ed25519
    ) {
        return Err(I2PError::Unsupported(
            "offline signature: unsupported transient signing key type",
        ));
    }
    offset += 6;
    // i2pd: `if (offset + keyLen >= len) return nullptr;`
    if buf.len().saturating_sub(offset) < key_len + 1 {
        return Ok(None);
    }
    let public_key = buf[offset..offset + key_len].to_vec();
    offset += key_len;
    let signature_len = verifier.offline_signature_len()?;
    // i2pd: `if (offset + verifier->GetSignatureLen() >= len) ...`
    if buf.len().saturating_sub(offset) < signature_len + 1 {
        return Ok(None);
    }
    let signed = &buf[signed_start..signed_start + 6 + key_len];
    if verifier
        .verify_offline_signed(signed, &buf[offset..offset + signature_len])
        .is_err()
    {
        return Ok(None);
    }
    offset += signature_len;
    Ok(Some((TransientVerifier::new(key_type, public_key), offset)))
}

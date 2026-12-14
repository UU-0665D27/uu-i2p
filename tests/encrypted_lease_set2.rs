//! Тесты [`EncryptedLeaseSet2`] (store type 5): внешний слой без
//! расшифровки.
//!
//! Повторяем `LeaseSet2::ReadFromBufferEncrypted` (`LeaseSet.cpp:495-640`)
//! в том виде, в каком его видит флудфилл: `key == nullptr`, Layer 2 не
//! разбирается, буфер урезается до подписи (`SetBufferLen`).

use uu_i2p::{
    EncryptedLeaseSet2, I2PError, LEASESET2_FLAG_OFFLINE_KEYS,
    NETDB_STORE_TYPE_ENCRYPTED_LEASESET2, numeric::tags, private_keys::I2PPrivateKeys,
    signature::SigningKeyType,
};

/// Blinded-тип подписи в сети — `RedDSA` (11); i2pd проверяет его тем же
/// `EDDSA25519Verifier`, что и `EdDSA` (`Signature.h:583`).
const RED_DSA: u16 = 11;

/// Блок offline-подписи: `expires | key_type | pubkey | signature`,
/// авторизованный `authorizer` (blinded-ключ внешнего слоя).
fn offline_block(authorizer: &I2PPrivateKeys, transient: &I2PPrivateKeys, expires: u32) -> Vec<u8> {
    let mut block = Vec::new();
    block.extend_from_slice(&expires.to_be_bytes());
    block.extend_from_slice(
        &transient
            .public()
            .signing_key_type()
            .expect("тип transient")
            .as_u16()
            .to_be_bytes(),
    );
    block.extend_from_slice(&transient.public().signing_public_key().expect("ключ"));
    let auth = authorizer.sign(&block).expect("offline authorization");
    block.extend_from_slice(&auth);
    block
}

/// Собирает внешний слой `EncryptedLeaseSet2`.
///
/// `blinded` — ключ, которому авторизует offline-блок и которым
/// проверяется подпись, если offline нет; `signing` — ключ, которым
/// подписан объект (он же transient при offline).
fn build(
    blinded: &I2PPrivateKeys,
    signing: &I2PPrivateKeys,
    published: u32,
    expires: u16,
    flags: u16,
    offline: Option<&[u8]>,
    ciphertext: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&RED_DSA.to_be_bytes());
    out.extend_from_slice(&blinded.public().signing_public_key().expect("blinded"));
    out.extend_from_slice(&published.to_be_bytes());
    out.extend_from_slice(&expires.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    if let Some(block) = offline {
        out.extend_from_slice(block);
    }
    out.extend_from_slice(
        &u16::try_from(ciphertext.len())
            .expect("ciphertext < 64K")
            .to_be_bytes(),
    );
    out.extend_from_slice(ciphertext);
    let mut signed = vec![NETDB_STORE_TYPE_ENCRYPTED_LEASESET2];
    signed.extend_from_slice(&out);
    out.extend_from_slice(&signing.sign(&signed).expect("sign"));
    out
}

fn plain(published: u32, expires: u16, ciphertext: &[u8]) -> Vec<u8> {
    let blinded = I2PPrivateKeys::generate_default().expect("blinded");
    build(&blinded, &blinded, published, expires, 0, None, ciphertext)
}

#[test]
fn parse_minimal() {
    let blinded = I2PPrivateKeys::generate_default().expect("blinded");
    let bytes = build(
        &blinded,
        &blinded,
        1_700_000_000,
        3600,
        0,
        None,
        &[0xAB; 40],
    );
    let ls = EncryptedLeaseSet2::from_buffer(&bytes, 1_700_000_000).expect("parse");

    assert_eq!(ls.blinded_key_type(), SigningKeyType::RedDsaSha512Ed25519);
    assert_eq!(
        ls.blinded_public_key(),
        blinded
            .public()
            .signing_public_key()
            .expect("ключ")
            .as_slice()
    );
    assert_eq!(ls.published_timestamp(), 1_700_000_000);
    assert_eq!(ls.expires(), 3600);
    assert_eq!(ls.expiration_time_ms(), 1_700_003_600_000);
    assert_eq!(ls.flags(), 0);
    assert!(!ls.is_offline_signed());
    assert!(ls.transient().is_none());
    assert!(ls.offline().is_none());
    assert_eq!(ls.outer_ciphertext(), &[0xAB; 40]);
    assert_eq!(ls.signature().len(), 64);
    assert_eq!(ls.buffer_len(), bytes.len());

    ls.verify(&bytes).expect("verify");
}

#[test]
fn trailing_bytes_are_dropped() {
    // i2pd `SetBufferLen (offset)` (`LeaseSet.cpp:576-580`): хвост после
    // подписи в буфере не остаётся.
    let blinded = I2PPrivateKeys::generate_default().expect("blinded");
    let body = build(&blinded, &blinded, 1_700_000_000, 600, 0, None, &[0x11; 32]);
    let mut padded = body.clone();
    padded.extend_from_slice(&[0xEE; 9]);

    let ls = EncryptedLeaseSet2::from_buffer(&padded, 1_700_000_000).expect("parse");
    assert_eq!(ls.buffer_len(), body.len());
    assert!(ls.buffer_len() < padded.len());
    ls.verify(&padded).expect("verify с хвостом");

    // Хвост не влияет на разбор: байты до `buffer_len` дают тот же объект.
    let cut = EncryptedLeaseSet2::from_buffer(&padded[..ls.buffer_len()], 1_700_000_000)
        .expect("parse truncated");
    assert_eq!(cut, ls);
}

#[test]
fn every_strict_prefix_is_rejected() {
    let body = plain(1_700_000_000, 600, &[0x22; 32]);
    for len in 0..body.len() {
        assert!(
            EncryptedLeaseSet2::from_buffer(&body[..len], 1_700_000_000).is_err(),
            "префикс {len} из {} разобрался",
            body.len()
        );
    }
}

#[test]
fn tampered_body_fails_verify() {
    let mut tampered = plain(1_700_000_000, 600, &[0x33; 32]);
    let ls = EncryptedLeaseSet2::from_buffer(&tampered, 1_700_000_000).expect("parse");
    // Байт внутри blinded-ключа: структура не меняется, подпись — да.
    tampered[2] ^= 0xFF;
    assert!(matches!(ls.verify(&tampered), Err(I2PError::Malformed(_))));
}

#[test]
fn tampered_signature_fails_verify() {
    // Подпись хранится отдельно от буфера, поэтому «портить» надо тело
    // до разбора: `verify(buf)` сверяет `buf[..signed_len]` с подписью
    // из объекта.
    let mut tampered = plain(1_700_000_000, 600, &[0x44; 32]);
    let last = tampered.len() - 1;
    tampered[last] ^= 0xFF;
    let ls = EncryptedLeaseSet2::from_buffer(&tampered, 1_700_000_000).expect("parse");
    assert!(matches!(ls.verify(&tampered), Err(I2PError::Malformed(_))));
}

#[test]
fn short_buffer_for_verify_is_invalid_length() {
    let body = plain(1_700_000_000, 600, &[0x55; 32]);
    let ls = EncryptedLeaseSet2::from_buffer(&body, 1_700_000_000).expect("parse");
    assert!(matches!(
        ls.verify(&body[..10]),
        Err(I2PError::InvalidLength { .. })
    ));
}

#[test]
fn offline_signed_outer_layer() {
    // Авторизация offline-блока проверяется blinded-ключом, сам объект
    // подписан transient-ключом (`LeaseSet.cpp:521-530`).
    let blinded = I2PPrivateKeys::generate_default().expect("blinded");
    let transient = I2PPrivateKeys::generate_default().expect("transient");
    let now = 1_700_000_000_u32;
    let block = offline_block(&blinded, &transient, now + 3600);
    let body = build(
        &blinded,
        &transient,
        now,
        600,
        LEASESET2_FLAG_OFFLINE_KEYS,
        Some(&block),
        &[0x66; 32],
    );

    let ls = EncryptedLeaseSet2::from_buffer(&body, u64::from(now)).expect("parse");
    assert!(ls.is_offline_signed());
    assert_eq!(
        ls.transient().expect("transient").public_key(),
        transient
            .public()
            .signing_public_key()
            .expect("ключ")
            .as_slice()
    );
    assert_eq!(ls.offline(), Some(block.as_slice()));
    ls.verify(&body).expect("verify transient");

    // Подмена подписи авторизации ломает offline-блок.
    let mut broken = body;
    let block_start = 2 + 32 + 8;
    broken[block_start + block.len() - 1] ^= 0xFF;
    assert!(matches!(
        EncryptedLeaseSet2::from_buffer(&broken, u64::from(now)),
        Err(I2PError::Malformed(_))
    ));
}

#[test]
fn expired_offline_block_is_rejected_but_cached_parse_accepts() {
    // i2pd разбирает объект один раз (`ProcessOfflineSignature`), поэтому
    // истечение offline-блока не делает уже принятый объект невалидным.
    let blinded = I2PPrivateKeys::generate_default().expect("blinded");
    let transient = I2PPrivateKeys::generate_default().expect("transient");
    let now = 1_700_000_000_u32;
    let block = offline_block(&blinded, &transient, now - 1);
    let body = build(
        &blinded,
        &transient,
        now,
        600,
        LEASESET2_FLAG_OFFLINE_KEYS,
        Some(&block),
        &[0x77; 32],
    );

    assert!(matches!(
        EncryptedLeaseSet2::from_buffer(&body, u64::from(now)),
        Err(I2PError::Malformed(_))
    ));
    EncryptedLeaseSet2::from_cached_buffer(&body).expect("из кэша");
}

#[test]
fn published_plus_expires_wrap_is_numeric_range() {
    // i2pd `LeaseSet.cpp:514`: сумма считается в 32-битном беззнаковом
    // типе и заворачивается (та же находка, что запись 48).
    let body = plain(u32::MAX, u16::MAX, &[0x88; 32]);
    match EncryptedLeaseSet2::from_buffer(&body, 0) {
        Err(I2PError::NumericRange { tag, .. }) => assert_eq!(
            tag,
            tags::ENCRYPTED_LEASESET2_PUBLISHED_PLUS_EXPIRES,
            "метка должна быть именно этим местом конверсии"
        ),
        other => panic!("ожидали NumericRange, получили {other:?}"),
    }
}

#[test]
fn published_plus_expires_at_u32_max_is_accepted() {
    // Граница: сумма ровно `u32::MAX` ещё влезает.
    let body = plain(u32::MAX - 3600, 3600, &[0x99; 32]);
    let ls = EncryptedLeaseSet2::from_buffer(&body, 0).expect("parse");
    assert_eq!(ls.expiration_time_ms(), u64::from(u32::MAX) * 1000);
}

#[test]
fn unknown_blinded_key_type_is_rejected() {
    let mut body = plain(1_700_000_000, 600, &[0xAA; 32]);
    body[0..2].copy_from_slice(&0xFFFF_u16.to_be_bytes());
    assert!(matches!(
        EncryptedLeaseSet2::from_buffer(&body, 1_700_000_000),
        Err(I2PError::UnknownSigningKeyType(0xFFFF))
    ));
}

#[test]
fn non_blindable_signing_type_is_unsupported() {
    // ECDSA (тип 1) i2pd тоже умеет проверять, но у нас реализованы
    // только EdDSA/RedDSA — отдаём `Unsupported`, а не «валидно».
    let mut body = plain(1_700_000_000, 600, &[0xBB; 32]);
    body[0..2].copy_from_slice(&1_u16.to_be_bytes());
    assert!(matches!(
        EncryptedLeaseSet2::from_buffer(&body, 1_700_000_000),
        Err(I2PError::Unsupported(_))
    ));
}

#[test]
fn empty_outer_ciphertext_is_accepted_like_i2pd() {
    // i2pd не проверяет длину ciphertext'а: подписанный объект с
    // `lenOuterCiphertext = 0` он считает валидным (запись 50 в
    // `notes/i2pd-bugs.md`). Это не наша валидация — повторяем.
    let body = plain(1_700_000_000, 600, &[]);
    let ls = EncryptedLeaseSet2::from_buffer(&body, 1_700_000_000).expect("parse");
    assert_eq!(ls.outer_ciphertext(), &[] as &[u8]);
    ls.verify(&body).expect("verify");
}

//! Тесты [`Lsdb`] — хранилища `LeaseSet`'ов флудфилла.
//!
//! Правила взяты из i2pd `NetDb::AddLeaseSet`/`AddLeaseSet2`/
//! `ManageLeaseSets`, поэтому проверяем не только «сохранил/отдал»,
//! но и порядок версий, `unpublished`, истечение и типы.

use std::time::{SystemTime, UNIX_EPOCH};

use uu_i2p::{
    ENCRYPTION_KEY_SIZE, I2PError, I2PTag, IdentHash, LEASE_ENDDATE_THRESHOLD_MS,
    LEASESET2_FLAG_UNPUBLISHED_LEASESET, Lease, LeaseSet, LeaseSet2, Lsdb, LsdbOutcome,
    MAX_LS_BUFFER_SIZE, NETDB_STORE_TYPE_ENCRYPTED_LEASESET2, StoreType,
    private_keys::I2PPrivateKeys,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock before epoch")
        .as_millis()
        .try_into()
        .expect("millis fit u64")
}

fn now_secs() -> u32 {
    u32::try_from(now_ms() / 1000).expect("seconds fit u32")
}

fn lease(n: u8, end_date_ms: u64) -> Lease {
    Lease::new(IdentHash::from_array([n; 32]), u32::from(n), end_date_ms)
}

/// Подписанный `LeaseSet2` (тип 3) и его ключ (= `ident_hash`
/// destination'а).
fn signed_lease_set2(published: u32, expires: u16, lease_end_ms: u64) -> (IdentHash, Vec<u8>) {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let ls = LeaseSet2::from_keys(&keys, published, expires, vec![lease(1, lease_end_ms)])
        .expect("build ls2");
    let key = *keys.public().ident_hash();
    (key, ls.to_buffer().expect("serialize ls2"))
}

/// Подписанный `LeaseSet2` с offline-подписью (флаг `OFFLINE_KEYS`).
///
/// Возвращает ключ (= ident hash destination'а), байты и срок
/// offline-подписи: сам LS2 подписан transient-ключом, а блок
/// авторизации — долговременным ключом identity.
fn signed_offline_lease_set2(
    published: u32,
    expires: u16,
    offline_expires: u32,
    lease_end_ms: u64,
) -> (IdentHash, Vec<u8>) {
    let identity = I2PPrivateKeys::generate_default().expect("identity");
    let transient = I2PPrivateKeys::generate_default().expect("transient");
    let ident = identity.public();
    let transient_pub = transient.public();

    let mut offline = Vec::new();
    offline.extend_from_slice(&offline_expires.to_be_bytes());
    offline.extend_from_slice(
        &transient_pub
            .signing_key_type()
            .expect("тип transient")
            .as_u16()
            .to_be_bytes(),
    );
    offline.extend_from_slice(&transient_pub.signing_public_key().expect("ключ"));
    let auth = identity.sign(&offline).expect("offline authorization");
    offline.extend_from_slice(&auth);

    let mut out = vec![0u8; ident.full_len()];
    ident.to_buffer(&mut out).expect("identity to buffer");
    out.extend_from_slice(&published.to_be_bytes());
    out.extend_from_slice(&expires.to_be_bytes());
    out.extend_from_slice(&uu_i2p::LEASESET2_FLAG_OFFLINE_KEYS.to_be_bytes());
    out.extend_from_slice(&offline);
    out.extend_from_slice(&0u16.to_be_bytes()); // properties
    out.push(1); // key sections
    out.extend_from_slice(
        &uu_i2p::CryptoKeyType::EciesX25519Aead
            .as_u16()
            .to_be_bytes(),
    );
    out.extend_from_slice(&32u16.to_be_bytes());
    out.extend_from_slice(&[0xEE; 32]);
    out.push(1); // leases
    out.extend_from_slice(&lease(1, lease_end_ms).to_buffer_ls2().expect("lease"));

    let mut signed = vec![uu_i2p::NETDB_STORE_TYPE_STANDARD_LEASESET2];
    signed.extend_from_slice(&out);
    let signature = transient.sign(&signed).expect("transient signature");
    out.extend_from_slice(&signature);

    (*ident.ident_hash(), out)
}

/// Внешний слой `EncryptedLeaseSet2` (тип 5) с валидной подписью.
///
/// Ключ хранилища в i2pd — blinded destination hash, но `AddLeaseSet2`
/// его с identity не сверяет (запись 49 в `notes/i2pd-bugs.md`),
/// поэтому для `Lsdb` ключ безразличен.
fn signed_encrypted_lease_set2(
    published: u32,
    expires: u16,
    flags: u16,
    trailing: usize,
) -> (IdentHash, Vec<u8>) {
    let blinded = I2PPrivateKeys::generate_default().expect("blinded key");
    let mut out = Vec::new();
    // RedDSA (11): i2pd проверяет его тем же Ed25519-верификатором.
    out.extend_from_slice(&11u16.to_be_bytes());
    out.extend_from_slice(&blinded.public().signing_public_key().expect("ключ"));
    out.extend_from_slice(&published.to_be_bytes());
    out.extend_from_slice(&expires.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&32u16.to_be_bytes()); // outer ciphertext
    out.extend_from_slice(&[0xCC; 32]);
    let mut signed = vec![NETDB_STORE_TYPE_ENCRYPTED_LEASESET2];
    signed.extend_from_slice(&out);
    out.extend_from_slice(&blinded.sign(&signed).expect("sign"));
    out.extend(std::iter::repeat_n(0xEE_u8, trailing));
    (*blinded.public().ident_hash(), out)
}

/// Подписанный `LeaseSet` (тип 1).
///
/// Формат: identity | `encryption_key`[256] | `signing_key` | num | leases
/// | signature (i2pd `LeaseSet::ReadFromBuffer`).
fn signed_lease_set1(keys: &I2PPrivateKeys, leases: &[Lease]) -> Vec<u8> {
    let identity = keys.public();
    let mut out = vec![0u8; identity.full_len()];
    identity.to_buffer(&mut out).expect("identity to buffer");
    out.extend(std::iter::repeat_n(0xEE_u8, ENCRYPTION_KEY_SIZE));
    out.extend_from_slice(&identity.signing_public_key().expect("signing key"));
    out.push(u8::try_from(leases.len()).expect("lease count"));
    for lease in leases {
        out.extend_from_slice(&lease.to_buffer_ls1());
    }
    let signature = keys.sign(&out).expect("sign ls1");
    out.extend_from_slice(&signature);
    out
}

#[test]
fn empty_store() {
    let db = Lsdb::new();
    assert!(db.is_empty());
    assert_eq!(db.len(), 0);
    assert_eq!(db.total_bytes(), 0);
    assert!(db.get(&I2PTag::from_array([1; 32]), now_ms()).is_none());
}

#[test]
fn insert_lease_set2_and_get() {
    let mut db = Lsdb::new();
    let now = now_ms();
    let (key, bytes) = signed_lease_set2(now_secs(), 600, now + 600_000);

    let outcome = db
        .insert(key, StoreType::LeaseSet2, bytes.clone(), now)
        .expect("insert");
    assert_eq!(outcome, LsdbOutcome::Inserted);
    assert_eq!(db.len(), 1);
    assert_eq!(db.total_bytes(), bytes.len());

    let entry = db.get(&key, now).expect("entry");
    assert_eq!(entry.store_type(), StoreType::LeaseSet2);
    assert_eq!(entry.bytes(), bytes.as_slice());
    assert_eq!(entry.expires_ms(), u64::from(now_secs() + 600) * 1000);
    assert!(db.contains(&key, now));
}

#[test]
fn newer_lease_set2_replaces_older() {
    let mut db = Lsdb::new();
    let now = now_ms();
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let key = *keys.public().ident_hash();
    let older = LeaseSet2::from_keys(&keys, now_secs() - 100, 600, vec![lease(2, now + 600_000)])
        .expect("older")
        .to_buffer()
        .expect("older bytes");
    let newer = LeaseSet2::from_keys(&keys, now_secs(), 900, vec![lease(2, now + 900_000)])
        .expect("newer")
        .to_buffer()
        .expect("newer bytes");

    db.insert(key, StoreType::LeaseSet2, older.clone(), now)
        .expect("insert older");
    assert_eq!(
        db.insert(key, StoreType::LeaseSet2, newer.clone(), now)
            .expect("insert newer"),
        LsdbOutcome::Updated
    );
    assert_eq!(db.get(&key, now).expect("entry").bytes(), newer.as_slice());
    assert_eq!(db.total_bytes(), newer.len());

    // Обратный порядок — Stale, байты не меняются.
    assert_eq!(
        db.insert(key, StoreType::LeaseSet2, older, now)
            .expect("insert older again"),
        LsdbOutcome::Stale
    );
    assert_eq!(db.get(&key, now).expect("entry").bytes(), newer.as_slice());
}

#[test]
fn unpublished_lease_set2_is_rejected_and_removes_old() {
    let mut db = Lsdb::new();
    let now = now_ms();
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let key = *keys.public().ident_hash();

    let public = LeaseSet2::from_keys(&keys, now_secs(), 600, vec![lease(3, now + 600_000)])
        .expect("public")
        .to_buffer()
        .expect("public bytes");
    db.insert(key, StoreType::LeaseSet2, public, now)
        .expect("insert");
    assert_eq!(db.len(), 1);

    let unpublished = LeaseSet2::builder()
        .published_timestamp(now_secs() + 1)
        .expires(600)
        .unpublished()
        .add_lease(lease(3, now + 600_000))
        .build(&keys)
        .expect("unpublished")
        .to_buffer()
        .expect("unpublished bytes");

    assert_eq!(
        db.insert(key, StoreType::LeaseSet2, unpublished, now)
            .expect("insert unpublished"),
        LsdbOutcome::Rejected
    );
    // i2pd `AddLeaseSet2`: erase.
    assert_eq!(db.len(), 0);
}

#[test]
fn expired_lease_set2_is_rejected() {
    let mut db = Lsdb::new();
    let now = now_ms();
    let (key, bytes) = signed_lease_set2(now_secs() - 100, 10, now - 60_000);

    assert_eq!(
        db.insert(key, StoreType::LeaseSet2, bytes, now)
            .expect("insert"),
        LsdbOutcome::Rejected
    );
    assert!(db.is_empty());
}

#[test]
fn get_hides_expired_entry() {
    let mut db = Lsdb::new();
    let now = now_ms();
    let (key, bytes) = signed_lease_set2(now_secs(), 1, now + 1_000);
    db.insert(key, StoreType::LeaseSet2, bytes, now)
        .expect("insert");

    assert!(db.get(&key, now).is_some());
    let expires = u64::from(now_secs() + 1) * 1000;
    assert!(
        db.get(&key, expires + 1).is_none(),
        "по истечении запись не отдаётся"
    );
}

#[test]
fn expire_removes_before_formal_deadline() {
    let mut db = Lsdb::new();
    let now = now_ms();
    let (key, bytes) = signed_lease_set2(now_secs(), 60, now + 60_000);
    db.insert(key, StoreType::LeaseSet2, bytes, now)
        .expect("insert");

    let expires = u64::from(now_secs() + 60) * 1000;
    // i2pd `ManageLeaseSets`: ts > expiration - LEASE_ENDDATE_THRESHOLD.
    assert_eq!(db.expire(expires - LEASE_ENDDATE_THRESHOLD_MS), 0);
    assert_eq!(db.expire(expires - LEASE_ENDDATE_THRESHOLD_MS + 1), 1);
    assert!(db.is_empty());
    assert_eq!(db.total_bytes(), 0);
}

#[test]
fn remove_updates_total_bytes() {
    let mut db = Lsdb::new();
    let now = now_ms();
    let (key, bytes) = signed_lease_set2(now_secs(), 600, now + 600_000);
    let len = bytes.len();
    db.insert(key, StoreType::LeaseSet2, bytes, now)
        .expect("insert");
    assert_eq!(db.total_bytes(), len);

    let removed = db.remove(&key).expect("removed");
    assert_eq!(removed.bytes().len(), len);
    assert_eq!(db.total_bytes(), 0);
    assert!(db.remove(&key).is_none());
}

#[test]
fn too_long_is_rejected() {
    let mut db = Lsdb::new();
    let r = db.insert(
        I2PTag::from_array([1; 32]),
        StoreType::LeaseSet2,
        vec![0u8; MAX_LS_BUFFER_SIZE + 1],
        now_ms(),
    );
    assert!(matches!(r, Err(I2PError::InvalidLength { .. })));
}

#[test]
fn router_info_type_is_rejected() {
    let mut db = Lsdb::new();
    let r = db.insert(
        I2PTag::from_array([1; 32]),
        StoreType::RouterInfo,
        vec![0u8; 10],
        now_ms(),
    );
    assert!(matches!(r, Err(I2PError::Malformed(_))));
}

#[test]
fn meta_and_unknown_are_unsupported() {
    for store_type in [StoreType::MetaLeaseSet2, StoreType::Unknown(9)] {
        let mut db = Lsdb::new();
        let r = db.insert(
            I2PTag::from_array([1; 32]),
            store_type,
            vec![0u8; 10],
            now_ms(),
        );
        assert!(
            matches!(r, Err(I2PError::Unsupported(_) | I2PError::Malformed(_))),
            "{store_type:?}: {r:?}"
        );
    }
}

#[test]
fn encrypted_lease_set2_insert_and_get() {
    let mut db = Lsdb::new();
    let now = now_ms();
    let (key, bytes) = signed_encrypted_lease_set2(now_secs(), 600, 0, 0);

    let outcome = db
        .insert(key, StoreType::EncryptedLeaseSet2, bytes.clone(), now)
        .expect("insert");
    assert_eq!(outcome, LsdbOutcome::Inserted);
    assert_eq!(db.len(), 1);
    assert_eq!(db.total_bytes(), bytes.len());

    let entry = db.get(&key, now).expect("entry");
    assert_eq!(entry.store_type(), StoreType::EncryptedLeaseSet2);
    assert_eq!(entry.bytes(), bytes.as_slice());
    assert_eq!(entry.published_ms(), u64::from(now_secs()) * 1000);
    assert_eq!(
        entry.expires_ms(),
        u64::from(now_secs() + 600) * 1000,
        "срок — (published + expires) * 1000"
    );
}

#[test]
fn encrypted_lease_set2_trailing_bytes_are_dropped() {
    // i2pd `SetBufferLen (offset)` (`LeaseSet.cpp:576-580`): в netDb и на
    // ответ на lookup идёт только подписанная часть с подписью.
    let mut db = Lsdb::new();
    let now = now_ms();
    let trailing = 9;
    let (key, bytes) = signed_encrypted_lease_set2(now_secs(), 600, 0, trailing);

    let outcome = db
        .insert(key, StoreType::EncryptedLeaseSet2, bytes.clone(), now)
        .expect("insert");
    assert_eq!(outcome, LsdbOutcome::Inserted);

    let stored = db.get(&key, now).expect("entry").bytes();
    assert_eq!(stored.len(), bytes.len() - trailing);
    assert_eq!(stored, &bytes[..stored.len()]);
}

#[test]
fn encrypted_lease_set2_ignores_unpublished_flag() {
    // Внешний слой i2pd флаг `UNPUBLISHED_LEASESET` не читает
    // (`LeaseSet.cpp:519-520`), поэтому `IsPublic()` остаётся `true` и
    // такой объект хранится.
    let mut db = Lsdb::new();
    let now = now_ms();
    let (key, bytes) =
        signed_encrypted_lease_set2(now_secs(), 600, LEASESET2_FLAG_UNPUBLISHED_LEASESET, 0);

    let outcome = db
        .insert(key, StoreType::EncryptedLeaseSet2, bytes, now)
        .expect("insert");
    assert_eq!(outcome, LsdbOutcome::Inserted);
}

#[test]
fn encrypted_lease_set2_bad_signature_is_rejected() {
    let mut db = Lsdb::new();
    let now = now_ms();
    let (key, mut bytes) = signed_encrypted_lease_set2(now_secs(), 600, 0, 0);
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;

    let r = db.insert(key, StoreType::EncryptedLeaseSet2, bytes, now);
    assert!(matches!(r, Err(I2PError::Malformed(_))), "{r:?}");
    assert!(db.is_empty());
}

#[test]
fn different_store_type_replaces_older_published() {
    // `AddLeaseSet2` (`NetDb.cpp:407-411`): другой store type — уже
    // повод заменить запись, даже если published меньше.
    let mut db = Lsdb::new();
    let now = now_ms();
    let (key, bytes5) = signed_encrypted_lease_set2(now_secs(), 600, 0, 0);
    assert_eq!(
        db.insert(key, StoreType::EncryptedLeaseSet2, bytes5, now)
            .expect("insert type 5"),
        LsdbOutcome::Inserted
    );

    let older = now_secs() - 100;
    let (_, bytes3) = signed_lease_set2(older, 600, now + 600_000);
    assert_eq!(
        db.insert(key, StoreType::LeaseSet2, bytes3, now)
            .expect("insert type 3"),
        LsdbOutcome::Updated,
        "тип 3 обязан вытеснить тип 5"
    );
    assert_eq!(
        db.get(&key, now).expect("entry").store_type(),
        StoreType::LeaseSet2
    );
}

#[test]
fn expired_encrypted_lease_set2_erases_entry_of_other_type() {
    // Ветка `IsExpired() → m_LeaseSets.erase (ident)` (`NetDb.cpp:419-424`)
    // срабатывает и на входящем типе 5: он «другой», поэтому не Stale.
    let mut db = Lsdb::new();
    let now = now_ms();
    let (key, bytes3) = signed_lease_set2(now_secs(), 600, now + 600_000);
    assert_eq!(
        db.insert(key, StoreType::LeaseSet2, bytes3, now)
            .expect("insert type 3"),
        LsdbOutcome::Inserted
    );

    // published в прошлом, expires = 0 → срок уже истёк.
    let (_, bytes5) = signed_encrypted_lease_set2(now_secs() - 5, 0, 0, 0);
    assert_eq!(
        db.insert(key, StoreType::EncryptedLeaseSet2, bytes5, now)
            .expect("insert expired type 5"),
        LsdbOutcome::Rejected
    );
    assert!(db.is_empty(), "истёкший тип 5 обязан стереть запись");
}

#[test]
fn encrypted_lease_set2_lives_through_expiration_timestamp() {
    // i2pd `IsExpired()` — это `ts > m_ExpirationTime`
    // (`LeaseSet.cpp:246-251`), поэтому ровно в отметке истечения запись
    // ещё живая и отдаётся на lookup (`NetDb.cpp:1042`).
    let mut db = Lsdb::new();
    let (key, bytes) = signed_encrypted_lease_set2(now_secs() - 600, 600, 0, 0);
    let expires = u64::from(now_secs()) * 1000;

    assert_eq!(
        db.insert(key, StoreType::EncryptedLeaseSet2, bytes, expires)
            .expect("insert"),
        LsdbOutcome::Inserted
    );
    assert!(
        db.get(&key, expires).is_some(),
        "в точке равенства i2pd ещё не считает запись истёкшей"
    );
    assert!(db.get(&key, expires + 1).is_none());
}

#[test]
fn lease_set1_lives_through_expiration_timestamp() {
    // `m_ExpirationTime` типа 1 — `max(end_date) + LEASE_ENDDATE_THRESHOLD`,
    // и `IsExpired()` так же Inclusive; но на разборе lease с
    // `now_s >= end_date + THRESHOLD` уже отбрасывается
    // (`LeaseSet.cpp:163-167`), поэтому вставить запись в точке равенства
    // нельзя.
    let mut db = Lsdb::new();
    let now = now_ms();
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let key = *keys.public().ident_hash();
    let end_date = now + 600_000;
    let expires = end_date + LEASE_ENDDATE_THRESHOLD_MS;

    let bytes = signed_lease_set1(&keys, &[lease(8, end_date)]);
    assert_eq!(
        db.insert(key, StoreType::LeaseSet, bytes, now)
            .expect("insert"),
        LsdbOutcome::Inserted
    );
    assert!(
        db.get(&key, expires).is_some(),
        "`IsExpired()` в точке равенства ложно"
    );
    assert!(db.get(&key, expires + 1).is_none());

    // В том же хранилище запись не «новее» (срок тот же) — `Stale`
    // (i2pd `AddLeaseSet`: «LeaseSet is older»). Отдельное хранилище
    // проверяет сам разбор: lease в точке равенства уже отброшен.
    let bytes = signed_lease_set1(&keys, &[lease(8, end_date)]);
    assert_eq!(
        db.insert(key, StoreType::LeaseSet, bytes, expires)
            .expect("insert at equality"),
        LsdbOutcome::Stale
    );
    let mut fresh = Lsdb::new();
    let bytes = signed_lease_set1(&keys, &[lease(8, end_date)]);
    assert_eq!(
        fresh
            .insert(key, StoreType::LeaseSet, bytes, expires)
            .expect("insert at equality into empty"),
        LsdbOutcome::Rejected,
        "i2pd отбрасывает lease в точке end_date + THRESHOLD"
    );
}

#[test]
fn tampered_lease_set2_signature_is_rejected() {
    let mut db = Lsdb::new();
    let now = now_ms();
    let (key, mut bytes) = signed_lease_set2(now_secs(), 600, now + 600_000);
    // Портим подпись (последний байт).
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;

    let r = db.insert(key, StoreType::LeaseSet2, bytes, now);
    assert!(matches!(r, Err(I2PError::Malformed(_))), "{r:?}");
    assert!(db.is_empty());
}

#[test]
fn lease_set1_insert_and_expiry() {
    let mut db = Lsdb::new();
    let now = now_ms();
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let key = *keys.public().ident_hash();
    let end_date = now + 600_000;
    let bytes = signed_lease_set1(&keys, &[lease(4, end_date)]);

    // Разбор/подпись — как в i2pd.
    LeaseSet::from_buffer(&bytes)
        .expect("parse ls1")
        .verify(&bytes)
        .expect("verify ls1");

    assert_eq!(
        db.insert(key, StoreType::LeaseSet, bytes, now)
            .expect("insert"),
        LsdbOutcome::Inserted
    );
    let entry = db.get(&key, now).expect("entry");
    assert_eq!(entry.store_type(), StoreType::LeaseSet);
    // i2pd добавляет LEASE_ENDDATE_THRESHOLD к сроку LS1.
    assert_eq!(entry.expires_ms(), end_date + LEASE_ENDDATE_THRESHOLD_MS);
    assert_eq!(entry.published_ms(), 0);
}

#[test]
fn expired_lease_set1_is_rejected() {
    let mut db = Lsdb::new();
    let now = now_ms();
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let key = *keys.public().ident_hash();
    let bytes = signed_lease_set1(&keys, &[lease(5, now - 60_000)]);

    assert_eq!(
        db.insert(key, StoreType::LeaseSet, bytes, now)
            .expect("insert"),
        LsdbOutcome::Rejected
    );
    assert!(db.is_empty());
}

#[test]
fn lease_set1_replaces_lease_set2() {
    // i2pd `AddLeaseSet` (`NetDb.cpp:383-395`): если лежит не тип 1,
    // запись создаётся заново и затирает `LeaseSet2`. Комментарий в i2pd
    // («we update only is existing LeaseSet is not LeaseSet2») расходится
    // с кодом — запись 51 в `notes/i2pd-bugs.md`.
    let mut db = Lsdb::new();
    let now = now_ms();
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let key = *keys.public().ident_hash();

    let ls2 = LeaseSet2::from_keys(&keys, now_secs(), 600, vec![lease(6, now + 600_000)])
        .expect("ls2")
        .to_buffer()
        .expect("ls2 bytes");
    db.insert(key, StoreType::LeaseSet2, ls2, now)
        .expect("insert ls2");

    let ls1 = signed_lease_set1(&keys, &[lease(6, now + 600_000)]);
    assert_eq!(
        db.insert(key, StoreType::LeaseSet, ls1, now)
            .expect("insert ls1"),
        LsdbOutcome::Updated
    );
    assert_eq!(
        db.get(&key, now).expect("entry").store_type(),
        StoreType::LeaseSet
    );
}

#[test]
fn invalid_lease_set1_is_rejected() {
    let mut db = Lsdb::new();
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let key = *keys.public().ident_hash();
    let mut bytes = signed_lease_set1(&keys, &[lease(7, now_ms() + 600_000)]);
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;

    let r = db.insert(key, StoreType::LeaseSet, bytes, now_ms());
    assert!(matches!(r, Err(I2PError::Malformed(_))), "{r:?}");
    assert!(db.is_empty());
}

#[test]
fn stores_offline_signed_lease_set2() {
    // i2pd `LeaseSet2` с `OFFLINE_KEYS`: хвостовая подпись проверяется
    // transient-ключом, identity в ключе записи остаётся destination'ом.
    let mut db = Lsdb::new();
    let now = now_ms();
    let (key, bytes) =
        signed_offline_lease_set2(now_secs(), 600, now_secs() + 86_400, now + 600_000);

    assert_eq!(
        db.insert(key, StoreType::LeaseSet2, bytes.clone(), now)
            .expect("insert"),
        LsdbOutcome::Inserted
    );
    let entry = db.get(&key, now).expect("entry");
    assert_eq!(entry.bytes(), bytes.as_slice());
}

#[test]
fn expired_offline_signature_is_rejected() {
    // Просроченный блок offline-подписи: i2pd
    // `ProcessOfflineSignature` возвращает `nullptr`, LS2 невалиден —
    // в хранилище он попасть не должен.
    let mut db = Lsdb::new();
    let now = now_ms();
    let published = now_secs() - 10_000;
    let (key, bytes) =
        signed_offline_lease_set2(published, 20_000, now_secs() - 1, now + 20_000_000);

    let err = db
        .insert(key, StoreType::LeaseSet2, bytes, now)
        .expect_err("просроченная offline-подпись");
    assert!(matches!(err, I2PError::Malformed(_)));
    assert!(db.is_empty());
}

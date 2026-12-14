#![no_main]

//! Фаззинг `EncryptedLeaseSet2` (store type 5): внешний слой без
//! расшифровки, как его видит флудфилл (`key == nullptr`).
//!
//! i2pd `LeaseSet2::ReadFromBufferEncrypted` (`LeaseSet.cpp:495-616`) в
//! этом режиме не разбирает Layer 2, а урезает буфер до подписи
//! (`SetBufferLen (offset)`, `:610-615`). Повторяем ровно это.
//!
//! Behavior assert'ы:
//!
//! - `NumericRange` на разборе допустим только с меткой
//!   `ENCRYPTED_LEASESET2_PUBLISHED_PLUS_EXPIRES` (та же находка, что
//!   запись 48);
//! - `buffer_len()` не может быть больше входа и не может расти при
//!   повторном разборе урезанного буфера: `SetBufferLen` только
//!   уменьшает (`LeaseSet.cpp:279-284`), хвост после подписи в хранилище
//!   не попадает;
//! - `expiration_time_ms()` обязан совпадать с `(published + expires) *
//!   1000`: у принятого объекта сумма уже проверена на влезание в `u32`;
//! - флаг `OFFLINE_KEYS` и transient-ключ ставятся вместе
//!   (`LeaseSet.cpp:516-526`), а блок offline-подписи лежит в буфере
//!   ровно там, где его прочитали;
//! - если внешняя подпись сходится, то подмена любого байта подписанной
//!   части (включая offline-блок и ciphertext) обязана её ломать —
//!   иначе подпись покрывала бы не всё тело (`LeaseSet.cpp:383-395`);
//! - `verify` не делает числовых конверсий: `NumericRange` оттуда —
//!   новая находка, а не известная.

use libfuzzer_sys::fuzz_target;
use uu_i2p::{EncryptedLeaseSet2, I2PError, LEASESET2_FLAG_OFFLINE_KEYS, numeric::tags};

fuzz_target!(|data: &[u8]| {
    // Время из входа: от него зависит только проверка срока offline-блока
    // (`LeaseSet.h:204-220`).
    let mut now = [0u8; 4];
    let take = data.len().min(4);
    now[..take].copy_from_slice(&data[..take]);
    let now_s = u64::from(u32::from_be_bytes(now));

    let lease_set = match EncryptedLeaseSet2::from_buffer(data, now_s) {
        Ok(lease_set) => lease_set,
        Err(I2PError::NumericRange { tag, .. }) => {
            assert_eq!(
                tag,
                tags::ENCRYPTED_LEASESET2_PUBLISHED_PLUS_EXPIRES,
                "EncryptedLeaseSet2: новая числовая конверсия в разборе: {tag}"
            );
            return;
        }
        Err(_) => return,
    };

    // `SetBufferLen` только урезает буфер.
    let stored = lease_set.buffer_len();
    assert!(
        stored <= data.len(),
        "EncryptedLeaseSet2: buffer_len {stored} больше входа {}",
        data.len()
    );

    // Хвост после подписи не влияет на объект: разбор ровно `stored`
    // байт даёт то же самое, а повторное урезание ничего не меняет.
    let truncated = EncryptedLeaseSet2::from_buffer(&data[..stored], now_s)
        .expect("EncryptedLeaseSet2: урезанный до buffer_len буфер не разбирается");
    assert_eq!(
        truncated, lease_set,
        "EncryptedLeaseSet2: хвост после подписи попал в разобранный объект"
    );
    assert_eq!(
        truncated.buffer_len(),
        stored,
        "EncryptedLeaseSet2: buffer_len меняется при повторном разборе"
    );

    // Сумма из `LeaseSet.cpp:514` влезает в `u32`: иначе был бы
    // `NumericRange` с меткой выше.
    assert!(
        u64::from(lease_set.published_timestamp()) + u64::from(lease_set.expires())
            <= u64::from(u32::MAX),
        "EncryptedLeaseSet2: принят объект с заворачивающейся суммой"
    );
    assert_eq!(
        (u64::from(lease_set.published_timestamp()) + u64::from(lease_set.expires())) * 1000,
        lease_set.expiration_time_ms(),
        "EncryptedLeaseSet2: expiration_time_ms расходится с (published + expires) * 1000"
    );

    // Флаг и transient-ключ ставятся вместе.
    assert_eq!(
        lease_set.flags() & LEASESET2_FLAG_OFFLINE_KEYS != 0,
        lease_set.is_offline_signed(),
        "EncryptedLeaseSet2: флаг OFFLINE_KEYS и transient-ключ рассинхронизированы"
    );

    // Границы частей, координаты которых выводятся из заголовка.
    let key_len = lease_set
        .blinded_key_type()
        .public_key_len()
        .expect("принятый blinded-тип обязан иметь длину ключа");
    let body_start = 2 + key_len + 8;
    let signed_len = stored - lease_set.signature().len();
    assert!(
        body_start <= signed_len,
        "EncryptedLeaseSet2: подпись короче заголовка"
    );
    if let Some(offline) = lease_set.offline() {
        assert_eq!(
            offline,
            &data[body_start..body_start + offline.len()],
            "EncryptedLeaseSet2: offline-блок не там, где его прочитали"
        );
        assert!(
            body_start + offline.len() <= signed_len,
            "EncryptedLeaseSet2: offline-блок вылез за подписанную часть"
        );
    }
    assert!(
        lease_set.outer_ciphertext().len() <= signed_len,
        "EncryptedLeaseSet2: ciphertext вылез за подписанную часть"
    );

    // Подпись покрывает всё тело до себя. Если она сходится, подмена
    // байта в подписанной части обязана её сломать.
    match lease_set.verify(data) {
        Ok(()) => {
            // Границы `verify` совпадают с разбором: урезанный буфер
            // проверяется так же, как исходный.
            assert!(
                lease_set.verify(&data[..stored]).is_ok(),
                "EncryptedLeaseSet2: подпись зависит от байт после подписи"
            );
            let mut buf = data.to_vec();
            let pos = signed_len / 2;
            buf[pos] ^= 0xFF;
            assert!(
                lease_set.verify(&buf).is_err(),
                "EncryptedLeaseSet2: подмена подписанной части не отвергнута"
            );
        }
        Err(I2PError::NumericRange { tag, .. }) => {
            panic!("EncryptedLeaseSet2: NumericRange в verify: {tag}")
        }
        Err(_) => {}
    }
});

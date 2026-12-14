#![no_main]

//! Фаззинг `LeaseSet2` (type 3/5/7): разбор произвольных байт, повторная
//! сериализация, проверка подписи.
//!
//! Behavior assert'ы:
//!
//! - флаг `OFFLINE_KEYS` и наличие transient-ключа обязаны совпадать:
//!   i2pd ставит `m_TransientVerifier` только когда флаг выставлен
//!   (`LeaseSet.cpp:340-350`), и наоборот;
//! - блок offline-подписи авторизован долговременным ключом identity,
//!   поэтому подмена любого его байта (`expires | key_type | pubkey |
//!   signature`) обязана сделать разбор невозможным — иначе подпись
//!   авторизации ничего не покрывала бы (`LeaseSet.h:204-220`);
//! - повторная сериализация успешно разобранного `LeaseSet2` не может
//!   вернуть [`I2PError::NumericRange`]: парсер держит `endDate` в
//!   миллисекундах, но исходные секунды были `u32`, поэтому обратная
//!   конверсия всегда влезает (i2pd усекает `uint64_t` в `htobe32`, но
//!   на реальном диапазоне это незаметно);
//! - если сериализация всё же падает, это протокольная ошибка
//!   (`Malformed`/`InvalidLength`), а не числовая — числовая означала бы,
//!   что мы нашли вход, на котором i2pd попадает в усечение.

use libfuzzer_sys::fuzz_target;
use uu_i2p::{I2PError, LEASESET2_FLAG_OFFLINE_KEYS, LeaseSet2, numeric::tags};

fuzz_target!(|data: &[u8]| {
    // Время тоже из входа: offline-подпись проверяет `expires`
    // относительно `now_s` (`LeaseSet.cpp:343-348`).
    let mut now = [0u8; 4];
    let take = data.len().min(4);
    now[..take].copy_from_slice(&data[..take]);
    let now_s = u64::from(u32::from_be_bytes(now));

    // Разбор `LeaseSet2` (type 3) из произвольных байт. Паники,
    // выходы за границы и бесконечные циклы здесь — баги парсера.
    //
    // `NumericRange` на разборе — записанная находка (запись 48 в
    // `notes/i2pd-bugs.md`): i2pd на `LeaseSet.cpp:338` заворачивает
    // `published + expires` по модулю 2^32, а наш парсер такой вход
    // отвергает по правилу AGENTS.md. Метка ошибки обязана быть именно
    // этой: любая другая — новая конверсия внутри разбора, которую
    // нельзя молча пропустить (иначе новая находка утонет в известной).
    let lease_set = match LeaseSet2::from_buffer(data, now_s) {
        Ok(lease_set) => lease_set,
        Err(I2PError::NumericRange { tag, .. }) => {
            assert_eq!(
                tag,
                tags::LEASESET2_PUBLISHED_PLUS_EXPIRES,
                "LeaseSet2: новая числовая конверсия в разборе: {tag}"
            );
            return;
        }
        Err(_) => return,
    };

    // Сумма из `LeaseSet.cpp:338` влезает в 32-битный беззнаковый тип:
    // иначе `from_buffer` вернул бы `NumericRange`.
    assert!(
        u64::from(lease_set.published_timestamp()) + u64::from(lease_set.expires())
            <= u64::from(u32::MAX),
        "LeaseSet2: принят LS2, у которого published + expires заворачивается в u32"
    );

    // i2pd сравнивает `published` из будущего по честному умножению
    // (`m_PublishedTimestamp*1000LL`), поэтому у принятого LS2 срок,
    // посчитанный из полей, обязан совпадать с `expiration_time_ms`.
    assert_eq!(
        (u64::from(lease_set.published_timestamp()) + u64::from(lease_set.expires())) * 1000,
        lease_set.expiration_time_ms(),
        "LeaseSet2: expiration_time_ms расходится с (published + expires) * 1000"
    );

    // Флаг и transient-ключ ставятся вместе: разбор без флага не может
    // оставить ключ, а с флагом — не может его потерять.
    assert_eq!(
        lease_set.flags() & LEASESET2_FLAG_OFFLINE_KEYS != 0,
        lease_set.is_offline_signed(),
        "LeaseSet2: флаг OFFLINE_KEYS и transient-ключ рассинхронизированы"
    );

    // Блок offline-подписи: 4 байта `expires` + 2 байта `key_type` +
    // ключ + подпись авторизации. Все они покрыты подписью identity.
    if let Some(offline) = lease_set.offline() {
        let start = lease_set.identity().full_len() + 8;
        let mut buf = data.to_vec();
        // Не больше четырёх позиций: каждая попытка — проверка подписи,
        // дорогая для libfuzzer'а. Шаг покрывает блок целиком.
        let step = (offline.len() / 4).max(1);
        for pos in (start..start + offline.len()).step_by(step).take(4) {
            if pos >= buf.len() {
                break;
            }
            buf[pos] ^= 0xFF;
            assert!(
                LeaseSet2::from_buffer(&buf, now_s).is_err(),
                "LeaseSet2: подмена offline-подписи не отвергнута"
            );
            buf[pos] ^= 0xFF;
        }
    }

    // Успешный разбор не должен падать при повторной сериализации и
    // разборе результата: проверяем, что `to_buffer`/`from_buffer`
    // согласованы.
    match lease_set.to_buffer() {
        Ok(bytes) => {
            assert!(
                LeaseSet2::from_buffer(&bytes, now_s).is_ok(),
                "пере-сериализованный LeaseSet2 не разбирается обратно"
            );
            // Уже принятый объект не зависит от текущего времени: i2pd
            // держит разобранный `LeaseSet2` и срок offline-подписи
            // повторно не сверяет (`LeaseSet.cpp:343-348`).
            assert!(
                LeaseSet2::from_cached_buffer(&bytes).is_ok(),
                "уже принятый LeaseSet2 не разбирается из кэша"
            );
        }
        Err(I2PError::NumericRange { .. }) => {
            panic!("LeaseSet2: NumericRange там, где i2pd усекает (см. AGENTS.md)");
        }
        Err(_) => {}
    }

    // Проверка подписи над исходными байтами тоже не должна паниковать:
    // сюда попадают любые типы ключей/подписей из identity.
    let _ = lease_set.verify(data);
});

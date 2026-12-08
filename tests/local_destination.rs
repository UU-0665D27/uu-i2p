//! Тесты локального destination'а: сборка `LeaseSet2` из своих
//! входящих туннелей и состояние публикации
//! (`LeaseSetDestination`, `libi2pd/Destination.cpp`).

use std::collections::HashSet;

use uu_i2p::{
    DatabaseStore, I2PError, IdentHash, LocalDestination, ReplyInstruction, StoreType,
    lease::Lease,
    lease_set_lease_count,
    private_keys::I2PPrivateKeys,
    tunnel_pool::{InboundLease, TUNNEL_EXPIRATION_THRESHOLD, TUNNEL_EXPIRATION_TIMEOUT},
};

fn keys() -> I2PPrivateKeys {
    I2PPrivateKeys::generate_default().expect("keys")
}

/// Число лиз с запасом: `inbound + 2`, но не больше `MAX_NUM_LEASES`
/// (`Destination.cpp:283-285`).
#[test]
fn lease_count_has_two_backups() {
    assert_eq!(lease_set_lease_count(0), 2);
    assert_eq!(lease_set_lease_count(14), 16);
    assert_eq!(lease_set_lease_count(16), 16);
    assert_eq!(lease_set_lease_count(20), 16);
}

/// `endDate = created + TUNNEL_EXPIRATION_TIMEOUT -
/// TUNNEL_EXPIRATION_THRESHOLD` (`LeaseSet.cpp:932-935`).
#[test]
fn lease_end_date_is_one_minute_before_expiration() {
    let lease = InboundLease::new(IdentHash::from_array([1; 32]), 7, 1_000);
    let end = lease.to_lease(1_000).expect("живой");
    assert_eq!(end.end_date_ms, (1_000 + 660 - 60) * 1000);
    assert!(lease.to_lease(1_600).is_none(), "за порогом истечения");
}

fn lease(seed: u8, tunnel_id: u32, created_at: u64) -> InboundLease {
    InboundLease::new(IdentHash::from_array([seed; 32]), tunnel_id, created_at)
}

/// `UpdateLeaseSet`/`CreateNewLeaseSet`: LS2 собирается из
/// установленных входящих, `endDate` — за минуту до истечения
/// (`LeaseSet.cpp:877-965`).
#[test]
fn builds_lease_set2_from_inbound_leases() {
    let keys = keys();
    let dest_hash = *keys.public().ident_hash();
    let mut destination = LocalDestination::new(keys);

    let changed = destination
        .update_lease_set(1_000, &[lease(0x11, 10, 900), lease(0x22, 20, 950)])
        .expect("LeaseSet2");
    assert!(changed, "первый LeaseSet2 — обновление");

    let ls = destination.lease_set().expect("LeaseSet2 собран");
    assert_eq!(ls.ident_hash(), &dest_hash);
    assert_eq!(ls.published_timestamp(), 1_000);
    assert_eq!(ls.leases().len(), 2);
    assert_eq!(
        ls.leases()[0],
        Lease::new(
            IdentHash::from_array([0x11; 32]),
            10,
            (900 + TUNNEL_EXPIRATION_TIMEOUT - TUNNEL_EXPIRATION_THRESHOLD) * 1000,
        )
    );
    assert_eq!(
        ls.leases()[1],
        Lease::new(
            IdentHash::from_array([0x22; 32]),
            20,
            (950 + TUNNEL_EXPIRATION_TIMEOUT - TUNNEL_EXPIRATION_THRESHOLD) * 1000,
        )
    );
    // expires = max(endDate) - published.
    assert_eq!(ls.expires(), 550);
    assert_eq!(ls.flags(), 0, "опубликованный LS2 без offline keys");

    // Подпись покрывает store type и сходится.
    let buf = ls.to_buffer().expect("to_buffer");
    ls.verify(&buf).expect("подпись LeaseSet2");

    // Повтор с тем же набором лиз — ничего не пересобирается.
    assert!(
        !destination
            .update_lease_set(1_001, &[lease(0x11, 10, 900), lease(0x22, 20, 950)])
            .expect("LeaseSet2"),
        "тот же набор лиз не требует публикации"
    );
}

/// `published timestamp` строго возрастает даже при обновлении в ту же
/// секунду (`Destination.cpp:1628-1632`).
#[test]
fn published_timestamp_strictly_increases() {
    let mut destination = LocalDestination::new(keys());

    destination
        .update_lease_set(1_000, &[lease(0x11, 1, 900)])
        .expect("первый");
    assert_eq!(
        destination.lease_set().expect("ls").published_timestamp(),
        1_000
    );

    // Набор изменился, а время то же — LS обязан стать новее.
    destination
        .update_lease_set(1_000, &[lease(0x11, 1, 900), lease(0x22, 2, 900)])
        .expect("второй");
    let ls = destination.lease_set().expect("ls");
    assert_eq!(ls.published_timestamp(), 1_001);
    assert_eq!(ls.leases().len(), 2);
}

/// Лизы старше `created + 660 - 60` в LS2 не попадают
/// (`LeaseSet.cpp:932-940`).
#[test]
fn skips_leases_past_expiration() {
    let mut destination = LocalDestination::new(keys());

    // Первый туннель уже слишком старый, второй ещё живой.
    destination
        .update_lease_set(2_000, &[lease(0x11, 1, 1_000), lease(0x22, 2, 1_700)])
        .expect("ls");
    let ls = destination.lease_set().expect("ls");
    assert_eq!(ls.leases().len(), 1);
    assert_eq!(
        ls.leases()[0].tunnel_gateway,
        IdentHash::from_array([0x22; 32])
    );
}

/// Совсем нечего публиковать — LS2 не собирается (i2pd отзывает
/// `LeaseSet`, а не рассылает пустой).
#[test]
fn no_live_leases_keeps_previous_lease_set() {
    let mut destination = LocalDestination::new(keys());

    assert!(
        !destination
            .update_lease_set(2_000, &[lease(0x11, 1, 1_000)])
            .expect("ls"),
        "нечего публиковать"
    );
    assert!(destination.lease_set().is_none());
}

/// Публикация идёт только после `PUBLISH_MIN_INTERVAL`, токен
/// снимается подтверждением/таймаутом.
#[test]
fn publish_lifecycle() {
    let mut destination = LocalDestination::new(keys());
    let dest_hash = *destination.ident_hash();
    destination
        .update_lease_set(1_000, &[lease(0x11, 7, 1_000)])
        .expect("ls");
    assert_eq!(*destination.ident_hash(), dest_hash);
    assert!(destination.due(1_000_000), "публиковать можно сразу");

    let reply = ReplyInstruction {
        tunnel_id: 42,
        gateway: IdentHash::from_array([0x33; 32]),
    };
    let store = destination
        .begin_publish(1_000_000, 0xABCD, reply, 1_500)
        .expect("DatabaseStore");
    assert_eq!(store.store_type, StoreType::LeaseSet2);
    assert_eq!(store.key, dest_hash);
    assert_eq!(store.reply_token, 0xABCD);
    assert_eq!(store.reply_instruction, Some(reply));
    let parsed = DatabaseStore::from_buffer(&store.to_buffer().expect("buffer")).expect("parse");
    assert_eq!(parsed.key, dest_hash);
    assert_eq!(parsed.reply_token, 0xABCD);
    assert_eq!(parsed.reply_instruction, Some(reply));

    assert!(destination.is_publish_pending());
    assert!(!destination.due(1_000_000), "пока ждём DeliveryStatus");
    assert!(!destination.confirm_publish(0xABCE), "чужой токен");
    assert!(destination.confirm_publish(0xABCD));
    assert!(!destination.is_publish_pending());
    assert!(!destination.needs_publish());

    // Изменился набор лиз — снова надо публиковать, но не раньше
    // `PUBLISH_MIN_INTERVAL` после отправки.
    destination.note_sent(1_000_000);
    destination
        .update_lease_set(1_010, &[lease(0x11, 7, 1_000), lease(0x22, 8, 1_000)])
        .expect("ls");
    assert!(!destination.due(1_019_999));
    assert!(destination.due(1_020_000));

    // Таймаут подтверждения.
    destination
        .begin_publish(1_020_000, 0x1234, reply, 1_400)
        .expect("DatabaseStore");
    assert_eq!(destination.handle_timeout(1_021_399), None);
    assert_eq!(destination.handle_timeout(1_021_400), Some(0x1234));
    assert!(destination.needs_publish());
    assert!(!destination.is_publish_pending());
}

/// `SchedulePublishRetry` откладывает следующую попытку на
/// `PUBLISH_RETRY_INTERVAL`.
#[test]
fn failed_publish_is_postponed() {
    let mut destination = LocalDestination::new(keys());
    destination
        .update_lease_set(1_000, &[lease(0x11, 1, 1_000)])
        .expect("ls");
    destination.schedule_retry(5_000_000);
    assert!(!destination.due(5_011_199));
    assert!(destination.due(5_011_200));
}

/// Таймаут публикации — 1400 мс + latency (или 250 мс на хоп).
#[test]
fn publish_timeout_uses_latency_or_hops() {
    let known = LocalDestination::publish_timeout_ms(Some(4_000), 2, Some(6_000), 3);
    assert_eq!(known, 1_400 + 4 + 6);
    let unknown = LocalDestination::publish_timeout_ms(None, 2, None, 3);
    assert_eq!(unknown, 1_400 + 2 * 250 + 3 * 250);
}

/// `begin_publish` без LS2 или с нулевым токеном — ошибка.
#[test]
fn begin_publish_requires_lease_set_and_token() {
    let mut destination = LocalDestination::new(keys());
    let reply = ReplyInstruction {
        tunnel_id: 1,
        gateway: IdentHash::from_array([0x44; 32]),
    };
    assert!(matches!(
        destination.begin_publish(0, 7, reply, 1_000),
        Err(I2PError::Malformed(_))
    ));
    destination
        .update_lease_set(1_000, &[lease(0x11, 1, 1_000)])
        .expect("ls");
    assert!(matches!(
        destination.begin_publish(0, 0, reply, 1_000),
        Err(I2PError::Malformed(_))
    ));
}

/// Список исключённых флудфиллов живёт до подтверждения.
#[test]
fn excluded_floodfills_are_cleared_on_confirm() {
    let mut destination = LocalDestination::new(keys());
    destination
        .update_lease_set(1_000, &[lease(0x11, 1, 1_000)])
        .unwrap();
    let f1 = IdentHash::from_array([0x01; 32]);
    let f2 = IdentHash::from_array([0x02; 32]);
    destination.exclude(f1);
    destination.exclude(f2);
    assert_eq!(destination.excluded().len(), 2);
    let reply = ReplyInstruction {
        tunnel_id: 1,
        gateway: IdentHash::from_array([0x44; 32]),
    };
    destination
        .begin_publish(1_000_000, 9, reply, 1_400)
        .unwrap();
    assert!(destination.confirm_publish(9));
    assert_eq!(destination.excluded(), &HashSet::new());
}

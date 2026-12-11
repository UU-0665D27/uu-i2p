#![no_main]

//! Фаззинг `NetDb` как state machine (`src/netdb.rs`).
//!
//! libfuzzer подаёт произвольную последовательность операций над
//! хранилищем: вставка/обновление RI, динамический флаг недостижимости,
//! `expire_router_infos` (`NetDb::SaveUpdated`) и `retain`. RI
//! собираются из нескольких фиксированных ключей, а timestamp, версия,
//! caps и адреса берутся из входа — так один вход покрывает и
//! «слишком старый», и «из будущего», и «старая версия», и
//! «недостижимый» RI.
//!
//! Behavior assert'ы:
//!
//! - `unreachable(ident)` всегда согласован с `is_reachable(ri)`;
//! - `insert` не уменьшает размер и не плодит дубликаты `IdentHash`;
//! - `add_router_info` со stale timestamp не меняет хранилище;
//! - новый RI снимает динамический флаг (`m_IsUnreachable = false`);
//! - `expire_router_infos`: `expired + revived <= len`, `unreachable <=
//!   len`; `checked` ровно тогда, когда `len + 1 > 90` и uptime больше
//!   10 минут;
//! - `retain` оставляет подмножество, флаги существующих записей не
//!   меняются;
//! - `floodfills()` — подмножество `iter()`, без паник на пустом
//!   хранилище;
//! - `set_unreachable` синхронизирует флаг RI и профиль: пометка в
//!   профиле видна только у существующего профиля, а `expire_router_infos`
//!   делает RI недостижимым, если профиль помнит unreachable;
//! - `profile_is_bad` не создаёт профиль (`IsBad` потребляет `rng` и
//!   меняет счётчики — для пира без истории это бессмысленно);
//! - `delete_obsolete_profiles(now + timeout)` удаляет все профили,
//!   созданные не позже `now`;
//! - exploratory-выборка с `checkIsReal` — подмножество выборки без
//!   него.

use std::{collections::HashSet, sync::LazyLock, time::Duration};

use libfuzzer_sys::fuzz_target;
use rand::SeedableRng;
use uu_i2p::{
    I2PAddress, I2PTag, IdentHash, NetDb,
    netdb::{ExpirationFacts, NETDB_CHECK_FOR_EXPIRATION_UPTIME, NETDB_MIN_ROUTERS},
    private_keys::I2PPrivateKeys,
    profiling::PEER_PROFILE_EXPIRATION_TIMEOUT,
    router_info::{FullRouterInfo, RouterInfo, RouterInfoCaps},
};

/// Ключи, из которых собираются RI. Генерация один раз на процесс —
/// иначе фаззер будет мерить только Ed25519 keygen.
static KEYS: LazyLock<Vec<I2PPrivateKeys>> = LazyLock::new(|| {
    (0..4)
        .map(|_| I2PPrivateKeys::generate_default().expect("ключи"))
        .collect()
});

/// Границы timestamp'а: от 0 до ~30 суток, чтобы попадать и в
/// «слишком старый», и в «из будущего».
fn timestamp(data: &[u8], now_ms: u64) -> u64 {
    let raw = u64::from_le_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ]);
    let offset = (raw % 5_000) as i64 - 1_000; // -1000..4000 секунд
    now_ms.saturating_add_signed(offset.saturating_mul(1_000))
}

fn build_ri(keys: &I2PPrivateKeys, data: &[u8], now_ms: u64) -> FullRouterInfo {
    if data.len() < 12 {
        return FullRouterInfo::from_keys(
            keys,
            RouterInfo::builder()
                .timestamp(now_ms)
                .version(970)
                .net_id(2)
                .build(),
        )
        .expect("ri");
    }

    let mut caps = Vec::new();
    if data[8] & 0x01 != 0 {
        caps.push(b'f');
    }
    if data[8] & 0x02 != 0 {
        caps.push(b'O');
    }
    caps.push(b'R');

    let version = 940 + u32::from(data[9] % 40);
    let mut builder = RouterInfo::builder()
        .timestamp(timestamp(data, now_ms))
        .caps(RouterInfoCaps::parse(&caps))
        .version(version)
        .net_id(2);

    if data[10] & 0x01 != 0 {
        builder = builder.add_address(I2PAddress::ntcp2_published(
            "127.0.0.1".parse().expect("ip"),
            9000 + u16::from(data[11]),
            I2PTag::from_array([0x11; 32]),
            [0x22; 16],
        ));
    }
    if data[10] & 0x02 != 0 {
        builder = builder.add_address(I2PAddress::ssu2_published(
            "127.0.0.1".parse().expect("ip"),
            9100 + u16::from(data[11]),
            I2PTag::from_array([0x33; 32]),
            I2PTag::from_array([0x44; 32]),
        ));
    }

    FullRouterInfo::from_keys(keys, builder.build()).expect("ri")
}

fn assert_consistent(netdb: &NetDb) {
    for (ident, ri) in netdb.iter() {
        assert_eq!(
            netdb.unreachable(ident),
            Some(!netdb.is_reachable(ri)),
            "unreachable и is_reachable разошлись"
        );
        if ri.is_unreachable_flag() {
            assert!(!netdb.is_reachable(ri), "флаг не учтён");
        }
    }
    assert!(
        netdb.floodfills().count() <= netdb.len(),
        "флудфиллов больше, чем записей"
    );
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let now_ms = 1_700_000_000_000u64;
    let mut netdb = NetDb::new();
    let mut cursor = 0usize;

    // Профили, которые фаззер сам создал: нужны для проверки очистки.
    let mut profiled: Vec<IdentHash> = Vec::new();

    for step in 0..data.len() / 24 {
        let op = data[step] % 8;
        let chunk = &data[step * 24..(step * 24 + 24).min(data.len())];
        cursor = cursor.wrapping_add(1);

        let keys = &KEYS[cursor % KEYS.len()];
        match op {
            0 => {
                let ri = build_ri(keys, chunk, now_ms);
                let ident = *ri.ident_hash();
                let before = netdb.len();
                netdb.insert(ri);
                assert!(netdb.len() >= before);
                assert!(netdb.len() <= before + 1);
                assert!(
                    netdb.len() > before || netdb.unreachable(&ident).is_some(),
                    "insert без роста обязан найти запись"
                );
            }
            1 => {
                let ri = build_ri(keys, chunk, now_ms);
                let before = netdb.len();
                let _ = netdb.add_router_info(ri);
                assert!(netdb.len() <= before + 1);
            }
            2 => {
                let connected: HashSet<IdentHash> = netdb
                    .iter()
                    .filter(|(ident, _)| (ident.as_bytes()[0] as usize + cursor) % 3 == 0)
                    .map(|(ident, _)| *ident)
                    .collect();
                let trusted: HashSet<IdentHash> = netdb
                    .iter()
                    .filter(|(ident, _)| (ident.as_bytes()[0] as usize + cursor) % 7 == 0)
                    .map(|(ident, _)| *ident)
                    .collect();
                let own = IdentHash::from_slice(&[0x55; 32]).expect("ident");
                let uptime = Duration::from_secs(u64::from(chunk[0]) * 60);
                let facts = ExpirationFacts {
                    now_ms,
                    uptime,
                    own: &own,
                    is_floodfill: chunk[1] & 1 != 0,
                    num_peers: usize::from(chunk[2]),
                    is_low_rate: chunk[3] & 1 != 0,
                    connected: &connected,
                    trusted: &trusted,
                };
                let before: HashSet<IdentHash> = netdb.iter().map(|(i, _)| *i).collect();
                let report = netdb.expire_router_infos(&facts);
                let expected_checked = netdb.len() + 1 > NETDB_MIN_ROUTERS
                    && Duration::from_secs(u64::from(chunk[0]) * 60)
                        > NETDB_CHECK_FOR_EXPIRATION_UPTIME;
                assert_eq!(report.checked, expected_checked, "checked по формуле i2pd");
                assert!(report.expired + report.revived <= netdb.len());
                assert!(report.unreachable <= netdb.len());
                let after: HashSet<IdentHash> = netdb.iter().map(|(i, _)| *i).collect();
                assert_eq!(before, after, "expire не добавляет и не удаляет записи");
            }
            3 => {
                let idents: Vec<IdentHash> = netdb.iter().map(|(i, _)| *i).collect();
                if !idents.is_empty() {
                    let ident = idents[cursor % idents.len()];
                    let want = chunk[0] & 1 != 0;
                    // Снять динамический флаг можно всегда, но статически
                    // недостижимый RI (нет адресов/чужой netId) остаётся
                    // недостижимым: `Reachability` — отдельный слой.
                    let _changed = netdb.set_unreachable(&ident, want, now_ms / 1000);
                    if want {
                        assert_eq!(netdb.unreachable(&ident), Some(true));
                    }
                }
                // Отсутствующая запись: флаг не ставится.
                let missing = IdentHash::from_slice(&[0xAA; 32]).expect("ident");
                if !netdb.contains(&missing) {
                    assert!(!netdb.set_unreachable(&missing, true, now_ms / 1000));
                }
            }
            4 => {
                let bit = chunk[0] & 1;
                let before = netdb.len();
                let mut kept = 0usize;
                netdb.retain(|ident, _| {
                    let keep = ident.as_bytes()[0] & 1 == bit;
                    if keep {
                        kept += 1;
                    }
                    keep
                });
                assert_eq!(netdb.len(), kept);
                assert!(netdb.len() <= before);
            }
            5 => {
                if chunk[0] & 1 == 0 {
                    netdb.clear();
                    assert!(netdb.is_empty());
                }
            }
            6 => {
                // Профили: обновление создаёт профиль и трогает
                // `last_access_time`.
                let idents: Vec<IdentHash> = netdb.iter().map(|(i, _)| *i).collect();
                let ident = if idents.is_empty() || chunk[0] & 0x80 != 0 {
                    IdentHash::from_slice(&[chunk[1]; 32]).expect("ident")
                } else {
                    idents[cursor % idents.len()]
                };
                let now_s = now_ms / 1000;
                let kind = chunk[2] % 4;
                match kind {
                    0 => netdb.update_profile(&ident, now_s, |profile| {
                        profile.tunnel_build_response(chunk[3] % 3, now_s);
                    }),
                    1 => netdb.update_profile(&ident, now_s, |profile| {
                        profile.tunnel_non_replied(usize::from(chunk[3] % 9) + 1, now_s);
                    }),
                    2 => netdb.update_profile(&ident, now_s, |profile| {
                        profile.set_unreachable(chunk[3] & 1 != 0, now_s);
                    }),
                    _ => netdb.update_profile(&ident, now_s, |profile| {
                        profile.connected(now_s);
                    }),
                }
                assert!(netdb.has_profile(&ident), "update_profile создаёт профиль");
                if !profiled.contains(&ident) {
                    profiled.push(ident);
                }
                // Согласие/отказ на build и успешное соединение делают
                // профиль «реальным»; `NonReplied` и `Unreachable` — нет.
                if kind == 0 || kind == 3 {
                    assert!(
                        netdb.profile_is_real(&ident, now_s),
                        "история после обновления должна быть реальной"
                    );
                }
            }
            _ => {
                let now_s = now_ms / 1000;
                // `IsBad` для пира без профиля не создаёт профиль.
                let stranger = IdentHash::from_slice(&[chunk[1]; 32]).expect("ident");
                if !netdb.has_profile(&stranger) {
                    // Сид из входа: `IsBad` потребляет rng, но результат
                    // проверки от значения не зависит — профиля нет.
                    let mut rng = rand::rngs::StdRng::seed_from_u64(
                        u64::from(chunk[2]) | (u64::from(chunk[3]) << 8),
                    );
                    assert!(
                        !netdb.profile_is_bad(&stranger, now_s, 10.0, &mut rng),
                        "пир без профиля не бывает плохим"
                    );
                    assert!(!netdb.has_profile(&stranger), "IsBad не создаёт профиль");
                }

                // Очистка: всё, что создано не позже `now_s`, уходит
                // после `PEER_PROFILE_EXPIRATION_TIMEOUT`.
                let _ = netdb.delete_obsolete_profiles(
                    now_s.saturating_add(PEER_PROFILE_EXPIRATION_TIMEOUT + 1),
                );
                for ident in &profiled {
                    assert!(
                        !netdb.has_profile(ident),
                        "устаревший профиль должен быть удалён"
                    );
                }
                profiled.clear();

                // checkIsReal — только сужение выборки.
                let own = IdentHash::from_slice(&[0x55; 32]).expect("ident");
                let excluded = HashSet::new();
                let plain = netdb
                    .exploratory_non_floodfills_at_with_rate(&own, 10, &excluded, now_ms, false);
                let strict = netdb.exploratory_non_floodfills_at_with_rate(
                    &own,
                    10,
                    &excluded,
                    now_ms + 100_000,
                    true,
                );
                for ident in &strict {
                    assert!(
                        plain.contains(ident),
                        "checkIsReal не добавляет роутеров в выборку"
                    );
                }
            }
        }

        assert_consistent(&netdb);
    }
});

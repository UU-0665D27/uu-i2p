#![no_main]

//! Фаззинг решения `SessionConfirmed` (`src/session_confirmed.rs`,
//! `libi2pd/NTCP2.cpp:1047-1119`, `libi2pd/SSU2Session.cpp:1353-1428`).
//!
//! i2pd кладёт присланный `RouterInfo` в netDb, а затем сверяет адрес и
//! `s=` **сохранённого** RI (`ri1`), а не присланного. Ошибка в порядке
//! или источнике проверок — это либо ложное принятие подменённого
//! адреса, либо ложный бан честного роутера.
//!
//! ## Шов
//!
//! Решение зависит от netDb только через
//! [`SessionConfirmedNetDb`]: вставка RI, наличие профиля, флаг
//! `Duplicated` и его установка. Фаззер подставляет `Mock`, целиком
//! заполняемый из входа (что лежит в netDb, помечен ли профиль, отказ
//! хранилища), поэтому один вход покрывает все ветки:
//!
//! - RI свежий / слишком старый / из будущего;
//! - в netDb уже есть более свежий RI;
//! - профиль существует и/или помечен `Duplicated`;
//! - опубликованный host совпадает/не совпадает с источником;
//! - `s=` совпадает/не совпадает, адрес опубликован/нет;
//! - хранилище отвергает вставку (`NetDb::AddRouterInfo` → `nullptr`).
//!
//! ## Behavior assert'ы
//!
//! Для каждого входа строится *независимое* ожидание из сырых полей
//! (timestamp'ы, host, `s=`, флаги) и сравнивается с результатом
//! `confirm_ntcp2`/`confirm_ssu2`:
//!
//! - `timestamp` старше 90 минут ⇒ `TooOld`, новее 2 минут ⇒
//!   `FromFuture`; ни в одном из случаев RI в netDb не попадает
//!   (i2pd проверяет свежесть до `AddRouterInfo`);
//! - иначе RI вставляется ровно один раз;
//! - `isOlder && profile->IsDuplicated` ⇒ `Duplicated`, и это не повод
//!   банить IP;
//! - host mismatch у старого RI ⇒ `HostMismatch{mark_duplicated: true}`
//!   и ровно одна пометка профиля; у свежего — `mark_duplicated: false`
//!   и профиль не создаётся;
//! - расхождение `s=` у опубликованного адреса ⇒ `ban_address()`, у
//!   неопубликованного — нет;
//! - успех возможен только когда host и `s=` совпали;
//! - IPv6-адрес сравнивается по /64, IPv4 — точно;
//! - отказ хранилища ⇒ `NetDbRejected`.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{Arc, LazyLock, Mutex},
};

use libfuzzer_sys::fuzz_target;
use uu_i2p::{
    I2PTag, IdentHash,
    netdb::{NETDB_EXPIRATION_TIMEOUT_THRESHOLD, NETDB_MIN_EXPIRATION_TIMEOUT},
    private_keys::I2PPrivateKeys,
    router_info::{FullRouterInfo, RouterInfo, RouterInfoCaps},
    router_info_address::I2PAddress,
    session_confirmed::{ConfirmedError, SessionConfirmedNetDb, confirm_ntcp2, confirm_ssu2},
};

/// Фиксированное «сейчас»: `confirm_*` не читают часы, поэтому вход
/// полностью определяет результат.
const NOW_MS: u64 = 1_700_000_000_000;

/// Ключи, которыми подписывается RI. Генерация один раз на процесс:
/// иначе фаззер мерил бы Ed25519 keygen.
static KEYS: LazyLock<Arc<I2PPrivateKeys>> =
    LazyLock::new(|| Arc::new(I2PPrivateKeys::generate_default().expect("ключи")));

/// `NETDB_EXPIRATION_TIMEOUT_THRESHOLD` в миллисекундах.
fn threshold_ms() -> u64 {
    u64::try_from(NETDB_EXPIRATION_TIMEOUT_THRESHOLD.as_millis()).unwrap_or(0)
}

/// `NETDB_MIN_EXPIRATION_TIMEOUT` в миллисекундах.
fn min_timeout_ms() -> u64 {
    u64::try_from(NETDB_MIN_EXPIRATION_TIMEOUT.as_millis()).unwrap_or(0)
}

/// netDb-заглушка, заполняемая из входа.
///
/// Повторяет `NetDb::AddRouterInfo` лишь в той части, которая влияет на
/// решение: «старее сохранённого — оставить сохранённый», «новее —
/// заменить», «отказ — вернуть `None`».
struct Mock {
    stored: Mutex<Option<Arc<FullRouterInfo>>>,
    profile: Mutex<bool>,
    duplicated: Mutex<bool>,
    /// Хранилище отказывает (`AddRouterInfo` вернул `nullptr`).
    reject: bool,
    /// Сколько раз решение вставляло RI.
    store_calls: Mutex<usize>,
    /// Сколько раз профиль помечали `Duplicated`.
    marks: Mutex<usize>,
    /// Endpoint'ы, записанные в профиль (`SetLastEndpoint`).
    endpoints: Mutex<Vec<SocketAddr>>,
}

impl Mock {
    fn new(stored: Option<Arc<FullRouterInfo>>, profile: bool, duplicated: bool, reject: bool) -> Self {
        Self {
            stored: Mutex::new(stored),
            profile: Mutex::new(profile),
            duplicated: Mutex::new(duplicated),
            reject,
            store_calls: Mutex::new(0),
            marks: Mutex::new(0),
            endpoints: Mutex::new(Vec::new()),
        }
    }

    fn store_calls(&self) -> usize {
        *self.store_calls.lock().expect("store_calls")
    }

    fn marks(&self) -> usize {
        *self.marks.lock().expect("marks")
    }

    fn is_duplicated(&self) -> bool {
        *self.duplicated.lock().expect("duplicated")
    }

    fn endpoints(&self) -> Vec<SocketAddr> {
        self.endpoints.lock().expect("endpoints").clone()
    }
}

impl SessionConfirmedNetDb for Mock {
    fn store_router_info(&self, ri: &FullRouterInfo) -> Option<Arc<FullRouterInfo>> {
        *self.store_calls.lock().expect("store_calls") += 1;
        if self.reject {
            return None;
        }
        let mut stored = self.stored.lock().expect("stored");
        if let Some(existing) = stored.as_ref() {
            if ri.body().timestamp <= existing.body().timestamp {
                return Some(Arc::clone(existing));
            }
            let updated = Arc::new(ri.clone());
            *stored = Some(Arc::clone(&updated));
            return Some(updated);
        }
        let inserted = Arc::new(ri.clone());
        *stored = Some(Arc::clone(&inserted));
        Some(inserted)
    }

    fn has_profile(&self, _ident: &IdentHash) -> bool {
        *self.profile.lock().expect("profile")
    }

    fn profile_is_duplicated(&self, _ident: &IdentHash) -> bool {
        *self.duplicated.lock().expect("duplicated")
    }

    fn mark_duplicated(&self, _ident: &IdentHash, _now_s: u64) {
        *self.marks.lock().expect("marks") += 1;
        *self.profile.lock().expect("profile") = true;
        *self.duplicated.lock().expect("duplicated") = true;
    }

    fn set_last_endpoint(&self, _ident: &IdentHash, endpoint: SocketAddr, _now_s: u64) {
        self.endpoints.lock().expect("endpoints").push(endpoint);
    }
}

/// Параметры одного RI из входа.
#[derive(Clone, Copy)]
struct RiFacts {
    timestamp: u64,
    host: IpAddr,
    published: bool,
    s: [u8; 32],
    ipv6: bool,
}

impl RiFacts {
    /// Совпадает ли опубликованный host с адресом источника.
    ///
    /// IPv4 — точно, IPv6 — по /64 (temporary address), как memcmp на 8
    /// байт в i2pd (`NTCP2.cpp:1110`, `SSU2Session.cpp:1412`).
    fn host_matches(self, remote: IpAddr) -> bool {
        match (self.host, remote) {
            (IpAddr::V4(a), IpAddr::V4(b)) => a == b,
            (IpAddr::V6(a), IpAddr::V6(b)) => a.octets()[..8] == b.octets()[..8],
            _ => false,
        }
    }
}

/// Строит RI с NTCP2- и SSU2-адресом одного семейства.
fn build_ri(facts: RiFacts) -> FullRouterInfo {
    let tag = I2PTag::from_array(facts.s);
    let intro = I2PTag::from_array([9_u8; 32]);
    let (ntcp2, ssu2) = if facts.published {
        (
            I2PAddress::ntcp2_published(facts.host, 12345, tag, [7_u8; 16]),
            I2PAddress::ssu2_published(facts.host, 12345, tag, intro),
        )
    } else if facts.ipv6 {
        (
            I2PAddress::ntcp2_unpublished(12345, tag, false, true),
            I2PAddress::ssu2_unpublished(12345, tag, intro, false, true),
        )
    } else {
        (
            I2PAddress::ntcp2_unpublished(12345, tag, true, false),
            I2PAddress::ssu2_unpublished(12345, tag, intro, true, false),
        )
    };
    let mut ssu2 = ssu2;
    if let Some(ssu) = ssu2.ssu.as_mut() {
        ssu.mtu = 1484;
    }
    let body = RouterInfo::builder()
        .timestamp(facts.timestamp)
        .add_address(ntcp2)
        .add_address(ssu2)
        .caps(RouterInfoCaps::parse(b"R"))
        .version(971)
        .net_id(2)
        .build();
    FullRouterInfo::from_keys(&KEYS, body).expect("RI")
}

/// Ожидаемая причина отказа (или `None` — успех), посчитанная из сырых
/// полей. Независимо от кода проверки.
fn expected_error(
    received: RiFacts,
    stored: Option<RiFacts>,
    remote: IpAddr,
    handshake: &[u8; 32],
    reject: bool,
    profile: bool,
    duplicated: bool,
) -> Option<ConfirmedError> {
    if NOW_MS > received.timestamp.saturating_add(min_timeout_ms()) {
        return Some(ConfirmedError::TooOld);
    }
    if received.timestamp > NOW_MS.saturating_add(threshold_ms()) {
        return Some(ConfirmedError::FromFuture);
    }
    if reject {
        return Some(ConfirmedError::NetDbRejected);
    }
    // i2pd сверяет адрес и `s=` того RI, что теперь в netDb.
    let current = match stored {
        Some(stored) if received.timestamp <= stored.timestamp => stored,
        _ => received,
    };
    let is_older = stored.is_some_and(|stored| {
        received.timestamp.saturating_add(threshold_ms()) < stored.timestamp
    });
    if is_older && profile && duplicated {
        return Some(ConfirmedError::Duplicated);
    }
    if current.published && !current.host_matches(remote) {
        return Some(ConfirmedError::HostMismatch {
            mark_duplicated: is_older,
        });
    }
    if current.s != *handshake {
        return Some(ConfirmedError::StaticKeyMismatch {
            ban: current.published,
        });
    }
    None
}

/// Опорный timestamp из смещения: диапазон покрывает «слишком старый»,
/// «из будущего» и обе стороны порога `isOlder`.
fn timestamp_from(offset: i64) -> u64 {
    let magnitude = offset.unsigned_abs().min(4 * 60 * 60 * 1000);
    if offset < 0 {
        NOW_MS.saturating_sub(magnitude)
    } else {
        NOW_MS.saturating_add(magnitude)
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    if rest.len() < 16 + 32 {
        return;
    }
    let ipv6 = flags & 1 != 0;
    let published = flags & 2 != 0;
    let profile = flags & 4 != 0;
    let duplicated = flags & 8 != 0;
    let reject = flags & 16 != 0;
    let perturb = flags & 32 != 0;
    let stored_exists = flags & 64 != 0;
    let same_key = flags & 128 != 0;

    let received_offset = i64::from_le_bytes({
        let mut raw = [0_u8; 8];
        raw.copy_from_slice(&rest[..8]);
        raw
    });
    let stored_offset = i64::from_le_bytes({
        let mut raw = [0_u8; 8];
        raw.copy_from_slice(&rest[8..16]);
        raw
    });
    let mut s = [0_u8; 32];
    s.copy_from_slice(&rest[16..48]);

    let host_bytes = &rest[48..];
    let host = if ipv6 {
        let mut octets = [0_u8; 16];
        for (i, slot) in octets.iter_mut().enumerate() {
            *slot = host_bytes.get(i).copied().unwrap_or(0);
        }
        // Не Yggdrasil (`0200::/7`): у него отдельное сравнение (7 байт
        // после первого), здесь проверяется общий случай /64. И не
        // unspecified (`::`) — такой host не считается адресом нужного
        // семейства (`is_v6`), для фаззера это была бы не та ветка.
        octets[0] = (octets[0] & 0xfc) | 0x04;
        IpAddr::V6(Ipv6Addr::from(octets))
    } else {
        let mut octets = [0_u8; 4];
        for (i, slot) in octets.iter_mut().enumerate() {
            *slot = host_bytes.get(i).copied().unwrap_or(0);
        }
        // Не unspecified (`0.0.0.0`): он не считается v4-адресом.
        octets[0] |= 1;
        IpAddr::V4(Ipv4Addr::from(octets))
    };

    // Источник: тот же host (совпадение) или соседний адрес (mismatch).
    let remote_ip = if perturb {
        match host {
            IpAddr::V4(v4) => {
                let mut octets = v4.octets();
                octets[3] ^= 0xff;
                IpAddr::V4(Ipv4Addr::from(octets))
            }
            IpAddr::V6(v6) => {
                let mut octets = v6.octets();
                octets[15] ^= 0xff;
                IpAddr::V6(Ipv6Addr::from(octets))
            }
        }
    } else {
        host
    };
    let remote = SocketAddr::new(remote_ip, 5555);

    let mut handshake = s;
    if !same_key {
        handshake[0] ^= 0xff;
    }

    let received = RiFacts {
        timestamp: timestamp_from(received_offset),
        host,
        published,
        s,
        ipv6,
    };
    let stored = stored_exists.then(|| RiFacts {
        timestamp: timestamp_from(stored_offset),
        host,
        published,
        s,
        ipv6,
    });
    let received_ri = build_ri(received);
    let stored_ri = stored.map(|facts| Arc::new(build_ri(facts)));
    let received_bytes = received_ri.to_buffer().expect("RI to_buffer");

    let expected = expected_error(received, stored, remote_ip, &handshake, reject, profile, duplicated);

    // NTCP2.
    let netdb = Mock::new(stored_ri.clone(), profile, duplicated, reject);
    let ntcp2 = confirm_ntcp2(&received_bytes, remote, &handshake, NOW_MS, Some(&netdb));
    assert_eq!(
        ntcp2.as_ref().err().copied(),
        expected,
        "NTCP2: ожидание из сырых полей"
    );
    if let Ok(ident) = &ntcp2 {
        assert_eq!(ident, received_ri.ident_hash(), "NTCP2: ident");
    }
    // Свежесть и версия проверяются до `AddRouterInfo` (`NTCP2.cpp:1060-1078`),
    // всё остальное — уже после вставки.
    let store_happens = !matches!(
        expected,
        Some(ConfirmedError::TooOld | ConfirmedError::FromFuture | ConfirmedError::OldVersion)
    );
    assert_eq!(
        netdb.store_calls(),
        usize::from(store_happens),
        "RI вставляется в netDb ровно один раз после проверки свежести"
    );
    let expected_marks = usize::from(matches!(
        expected,
        Some(ConfirmedError::HostMismatch {
            mark_duplicated: true
        })
    ));
    assert_eq!(
        netdb.marks(),
        expected_marks,
        "профиль помечается только у старого RI с чужим адресом"
    );
    assert_eq!(
        netdb.is_duplicated(),
        duplicated || expected_marks == 1,
        "Duplicated не появляется на пустом месте"
    );
    if let Some(error) = expected {
        assert_eq!(
            ntcp2.as_ref().err().copied(),
            Some(error),
            "NTCP2: причина"
        );
        assert_eq!(
            error.ban_address(),
            matches!(error, ConfirmedError::StaticKeyMismatch { ban: true }),
            "банить можно только за подмену s= опубликованного адреса"
        );
    }

    // SSU2: те же условия, свой разбор адреса.
    let netdb = Mock::new(stored_ri, profile, duplicated, reject);
    let ssu2 = confirm_ssu2(
        &received_bytes,
        remote,
        Some(handshake),
        NOW_MS,
        Some(&netdb),
    );
    assert_eq!(
        ssu2.as_ref().err().copied(),
        expected,
        "SSU2: ожидание из сырых полей"
    );
    if let Ok(confirmed) = &ssu2 {
        assert_eq!(confirmed.ident, *received_ri.ident_hash(), "SSU2: ident");
        assert_eq!(confirmed.mtu, 1484, "SSU2: MTU адреса собеседника");
        assert_eq!(confirmed.intro_key, [9_u8; 32], "SSU2: intro-ключ");
        assert_eq!(
            confirmed.published,
            published,
            "SSU2: признак публикации"
        );
    }
    assert_eq!(
        netdb.marks(),
        expected_marks,
        "SSU2: профиль помечается только у старого RI с чужим адресом"
    );
    // i2pd `SSU2Session.cpp:1431-1435`: endpoint неопубликованного адреса
    // попадает в профиль только при успешной проверке.
    let expected_endpoints = if expected.is_none() && !published {
        vec![remote]
    } else {
        Vec::new()
    };
    assert_eq!(
        netdb.endpoints(),
        expected_endpoints,
        "SSU2: SetLastEndpoint только для неопубликованного адреса после успешной проверки"
    );
});

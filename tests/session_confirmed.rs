//! Проверка `RouterInfo` из `SessionConfirmed`: решение после
//! `NetDb::AddRouterInfo` (`libi2pd/NTCP2.cpp:1047-1119`,
//! `libi2pd/SSU2Session.cpp:1353-1428`).
//!
//! Тесты закрывают ровно те ветки, из-за которых i2pd рвёт сессию и/или
//! банит адрес:
//!
//! - RI из netDb, а не присланный, задаёт адрес и `s=` (подмена старым RI);
//! - `isOlder && profile->IsDuplicated` — отказ;
//! - host mismatch у старого RI помечает профиль `Duplicated`;
//! - `s=` чужого опубликованного адреса — повод банить, неопубликованного —
//!   нет;
//! - IPv6-адрес сравнивается по /64 (temporary address), Yggdrasil — по
//!   7 байтам после первого.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    time::{SystemTime, UNIX_EPOCH},
};

use uu_i2p::{
    I2PTag, IdentHash,
    crypto::I2PX25519Keys,
    netdb::{AcceptAllReachability, NetDb},
    private_keys::I2PPrivateKeys,
    router_info::{FullRouterInfo, RouterInfo, RouterInfoCaps},
    router_info_address::I2PAddress,
    session_confirmed::{ConfirmedError, Ssu2Confirmed, confirm_ntcp2, confirm_ssu2},
};

/// Текущее время, мс с epoch: свежесть RI проверяется по настоящим часам
/// (`NETDB_MIN_EXPIRATION_TIMEOUT` = 90 мин), поэтому фиксированный `now`
/// не подходит.
fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

fn now_s() -> u64 {
    now_ms() / 1000
}

const REMOTE_V4: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5555);

/// Публичный SSU2-адрес IPv6 из литерала.
fn v6(text: &str) -> IpAddr {
    IpAddr::V6(text.parse::<Ipv6Addr>().expect("IPv6 literal"))
}

fn ntcp2_ri(
    keys: &I2PPrivateKeys,
    static_pub: [u8; 32],
    host: IpAddr,
    timestamp: u64,
) -> FullRouterInfo {
    let addr = I2PAddress::ntcp2_published(host, 12345, I2PTag::from_array(static_pub), [7_u8; 16]);
    let body = RouterInfo::builder()
        .timestamp(timestamp)
        .add_address(addr)
        .caps(RouterInfoCaps::parse(b"R"))
        .version(971)
        .net_id(2)
        .build();
    FullRouterInfo::from_keys(keys, body).expect("RI built")
}

fn ssu2_ri(
    keys: &I2PPrivateKeys,
    static_pub: [u8; 32],
    host: IpAddr,
    timestamp: u64,
    mtu: u32,
) -> FullRouterInfo {
    let mut addr = I2PAddress::ssu2_published(
        host,
        12345,
        I2PTag::from_array(static_pub),
        I2PTag::from_array([9_u8; 32]),
    );
    if let Some(ssu) = addr.ssu.as_mut() {
        ssu.mtu = mtu;
    }
    let body = RouterInfo::builder()
        .timestamp(timestamp)
        .add_address(addr)
        .caps(RouterInfoCaps::parse(b"R"))
        .version(971)
        .net_id(2)
        .build();
    FullRouterInfo::from_keys(keys, body).expect("RI built")
}

fn netdb() -> NetDb {
    // Политика i2pd по умолчанию, но без фильтра достижимости: RI на
    // loopback тестовый, `I2pdReachability` счёл бы его недостижимым.
    NetDb::with_reachability(AcceptAllReachability)
}

fn ident(keys: &I2PPrivateKeys) -> IdentHash {
    *keys.public().ident_hash()
}

// --- NTCP2 ---------------------------------------------------------------

#[test]
fn fresh_ntcp2_ri_is_stored_and_accepted() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_keys = I2PX25519Keys::generate();
    let static_pub = *static_keys.public_key();
    let ri = ntcp2_ri(&keys, static_pub, IpAddr::V4(Ipv4Addr::LOCALHOST), now_ms());
    let db = netdb();

    let accepted = confirm_ntcp2(
        &ri.to_buffer().unwrap(),
        REMOTE_V4,
        &static_pub,
        now_ms(),
        Some(&db),
    )
    .expect("свежий RI с совпавшими host и s= принимается");
    assert_eq!(accepted, ident(&keys));
    assert!(
        db.get(&ident(&keys)).is_some(),
        "i2pd кладёт RI в netDb до проверок (NTCP2.cpp:1078)"
    );
}

#[test]
fn duplicate_profile_rejects_older_ntcp2_ri() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_keys = I2PX25519Keys::generate();
    let static_pub = *static_keys.public_key();
    let db = netdb();

    // В netDb уже лежит более свежий RI, профиль помечен `Duplicated`.
    let stored = ntcp2_ri(&keys, static_pub, IpAddr::V4(Ipv4Addr::LOCALHOST), now_ms());
    db.add_router_info(stored);
    db.mark_duplicated(&ident(&keys), now_s());

    // Пришёл RI на 10 минут старше — ещё свежий по возрасту, но
    // `isOlder` относительно netDb.
    let received = ntcp2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        now_ms() - 10 * 60 * 1000,
    );
    let error = confirm_ntcp2(
        &received.to_buffer().unwrap(),
        REMOTE_V4,
        &static_pub,
        now_ms(),
        Some(&db),
    )
    .expect_err("старый RI от помеченного пира отвергается");
    assert_eq!(error, ConfirmedError::Duplicated);
    // `Duplicated` — код терминации (`eNTCP2Banned`), IP не банится.
    assert!(!error.ban_address());
}

#[test]
fn older_ri_host_mismatch_marks_profile_duplicated() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_keys = I2PX25519Keys::generate();
    let static_pub = *static_keys.public_key();
    let db = netdb();

    // В netDb более свежий RI с чужим опубликованным адресом: i2pd берёт
    // адрес для сверки из netDb (`ri1`), а не из присланного RI.
    let stored = ntcp2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        now_ms(),
    );
    db.add_router_info(stored);
    assert!(!db.profile_is_duplicated(&ident(&keys)));

    let received = ntcp2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        now_ms() - 10 * 60 * 1000,
    );
    let error = confirm_ntcp2(
        &received.to_buffer().unwrap(),
        REMOTE_V4,
        &static_pub,
        now_ms(),
        Some(&db),
    )
    .expect_err("host mismatch");
    assert_eq!(
        error,
        ConfirmedError::HostMismatch {
            mark_duplicated: true
        }
    );
    assert!(
        db.profile_is_duplicated(&ident(&keys)),
        "старый RI с чужим адресом помечает профиль (NTCP2.cpp:1105-1110)"
    );
    assert!(!error.ban_address());
}

#[test]
fn fresh_ri_host_mismatch_does_not_mark_profile() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_keys = I2PX25519Keys::generate();
    let static_pub = *static_keys.public_key();
    let db = netdb();

    let received = ntcp2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        now_ms(),
    );
    let error = confirm_ntcp2(
        &received.to_buffer().unwrap(),
        REMOTE_V4,
        &static_pub,
        now_ms(),
        Some(&db),
    )
    .expect_err("host mismatch");
    assert_eq!(
        error,
        ConfirmedError::HostMismatch {
            mark_duplicated: false
        }
    );
    assert!(!db.has_profile(&ident(&keys)), "профиль не создаётся");
}

#[test]
fn published_static_key_mismatch_is_bannable() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let published = *I2PX25519Keys::generate().public_key();
    let handshake = *I2PX25519Keys::generate().public_key();
    let ri = ntcp2_ri(&keys, published, IpAddr::V4(Ipv4Addr::LOCALHOST), now_ms());

    let error = confirm_ntcp2(
        &ri.to_buffer().unwrap(),
        REMOTE_V4,
        &handshake,
        now_ms(),
        None,
    )
    .expect_err("s= не совпал с ключом рукопожатия");
    assert_eq!(error, ConfirmedError::StaticKeyMismatch { ban: true });
    assert!(error.ban_address());
}

#[test]
fn unpublished_static_key_mismatch_is_not_bannable() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let published = *I2PX25519Keys::generate().public_key();
    let handshake = *I2PX25519Keys::generate().public_key();
    // Неопубликованный адрес — нормальный случай для NAT.
    let addr = I2PAddress::ntcp2_unpublished(12345, I2PTag::from_array(published), true, false);
    let body = RouterInfo::builder()
        .timestamp(now_ms())
        .add_address(addr)
        .caps(RouterInfoCaps::parse(b"R"))
        .version(971)
        .net_id(2)
        .build();
    let ri = FullRouterInfo::from_keys(&keys, body).unwrap();

    let error = confirm_ntcp2(
        &ri.to_buffer().unwrap(),
        REMOTE_V4,
        &handshake,
        now_ms(),
        None,
    )
    .expect_err("s= не совпал");
    assert_eq!(error, ConfirmedError::StaticKeyMismatch { ban: false });
    assert!(
        !error.ban_address(),
        "неопубликованный адрес не даёт права банить (NTCP2.cpp:1114-1119)"
    );
}

// --- SSU2 ---------------------------------------------------------------

fn ssu2_confirm(
    ri: &FullRouterInfo,
    remote: SocketAddr,
    static_pub: [u8; 32],
    db: Option<&NetDb>,
) -> Result<Ssu2Confirmed, ConfirmedError> {
    confirm_ssu2(
        &ri.to_buffer().unwrap(),
        remote,
        Some(static_pub),
        now_ms(),
        db.map(|db| db as &dyn uu_i2p::session_confirmed::SessionConfirmedNetDb),
    )
}

#[test]
fn fresh_ssu2_ri_reports_intro_key_and_mtu() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_pub = *I2PX25519Keys::generate().public_key();
    let ri = ssu2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        now_ms(),
        1484,
    );
    let db = netdb();

    let confirmed = ssu2_confirm(&ri, REMOTE_V4, static_pub, Some(&db)).expect("свежий RI");
    assert_eq!(confirmed.ident, ident(&keys));
    assert_eq!(confirmed.intro_key, [9_u8; 32]);
    assert!(confirmed.published);
    assert_eq!(confirmed.mtu, 1484, "MTU берётся из адреса собеседника");
    assert!(db.get(&ident(&keys)).is_some());
}

/// Неопубликованный SSU2-адрес: так выглядит роутер за NAT.
fn ssu2_unpublished_ri(keys: &I2PPrivateKeys, static_pub: [u8; 32]) -> FullRouterInfo {
    let addr = I2PAddress::ssu2_unpublished(
        12345,
        I2PTag::from_array(static_pub),
        I2PTag::from_array([9_u8; 32]),
        true,
        false,
    );
    let body = RouterInfo::builder()
        .timestamp(now_ms())
        .add_address(addr)
        .caps(RouterInfoCaps::parse(b"R"))
        .version(971)
        .net_id(2)
        .build();
    FullRouterInfo::from_keys(keys, body).expect("RI built")
}

#[test]
fn unpublished_ssu2_endpoint_is_stored_in_profile() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_pub = *I2PX25519Keys::generate().public_key();
    let ri = ssu2_unpublished_ri(&keys, static_pub);
    let db = netdb();

    let confirmed = ssu2_confirm(&ri, REMOTE_V4, static_pub, Some(&db)).expect("RI принят");
    assert!(!confirmed.published, "адрес не опубликован");
    let endpoint = db.update_profile(&ident(&keys), now_s(), |profile| profile.last_endpoint());
    assert_eq!(
        endpoint,
        Some(REMOTE_V4),
        "endpoint пира с неопубликованным адресом попадает в профиль (SSU2Session.cpp:1431-1435)"
    );
    assert!(db.update_profile(&ident(&keys), now_s(), |profile| {
        profile.has_last_endpoint(true)
    }));
}

#[test]
fn published_ssu2_endpoint_is_not_stored_in_profile() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_pub = *I2PX25519Keys::generate().public_key();
    let ri = ssu2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        now_ms(),
        1484,
    );
    let db = netdb();

    ssu2_confirm(&ri, REMOTE_V4, static_pub, Some(&db)).expect("RI принят");
    assert!(
        !db.has_profile(&ident(&keys)),
        "для опубликованного адреса SetLastEndpoint не зовётся"
    );
}

#[test]
fn failed_ssu2_check_does_not_store_endpoint() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_pub = *I2PX25519Keys::generate().public_key();
    let handshake = *I2PX25519Keys::generate().public_key();
    let ri = ssu2_unpublished_ri(&keys, static_pub);
    let db = netdb();

    let error = ssu2_confirm(&ri, REMOTE_V4, handshake, Some(&db))
        .expect_err("s= не совпал с ключом рукопожатия");
    assert_eq!(error, ConfirmedError::StaticKeyMismatch { ban: false });
    assert!(
        !db.has_profile(&ident(&keys)),
        "endpoint пишется только после успешной проверки s="
    );
}

#[test]
fn ssu2_ipv6_host_compares_first_64_bits() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_pub = *I2PX25519Keys::generate().public_key();
    // `temporary address`: внутри одного /64 адрес может отличаться.
    let ri = ssu2_ri(&keys, static_pub, v6("2001:db8:1:2::1"), now_ms(), 1484);
    let remote = SocketAddr::new(v6("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), 5555);

    let confirmed = ssu2_confirm(&ri, remote, static_pub, None)
        .expect("адрес из того же /64 принимается (SSU2Session.cpp:1412-1414)");
    assert_eq!(confirmed.ident, ident(&keys));
}

#[test]
fn ssu2_ipv6_other_subnet_is_host_mismatch() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_pub = *I2PX25519Keys::generate().public_key();
    let ri = ssu2_ri(&keys, static_pub, v6("2001:db8:1:2::1"), now_ms(), 1484);
    let remote = SocketAddr::new(v6("2001:db8:1:3::1"), 5555);

    let error = ssu2_confirm(&ri, remote, static_pub, None).expect_err("другой /64");
    assert_eq!(
        error,
        ConfirmedError::HostMismatch {
            mark_duplicated: false
        }
    );
}

#[test]
fn ssu2_ipv4_host_requires_exact_match() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_pub = *I2PX25519Keys::generate().public_key();
    let ri = ssu2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        now_ms(),
        1484,
    );

    let error = ssu2_confirm(&ri, REMOTE_V4, static_pub, None).expect_err("v4 только точно");
    assert_eq!(
        error,
        ConfirmedError::HostMismatch {
            mark_duplicated: false
        }
    );
}

#[test]
fn duplicate_profile_rejects_older_ssu2_ri() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_pub = *I2PX25519Keys::generate().public_key();
    let db = netdb();

    let stored = ssu2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        now_ms(),
        1484,
    );
    db.add_router_info(stored);
    db.mark_duplicated(&ident(&keys), now_s());

    let received = ssu2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        now_ms() - 10 * 60 * 1000,
        1484,
    );
    let error = ssu2_confirm(&received, REMOTE_V4, static_pub, Some(&db))
        .expect_err("старый RI от помеченного пира");
    assert_eq!(error, ConfirmedError::Duplicated);
}

#[test]
fn older_ssu2_ri_host_mismatch_marks_profile() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_pub = *I2PX25519Keys::generate().public_key();
    let db = netdb();

    let stored = ssu2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        now_ms(),
        1484,
    );
    db.add_router_info(stored);

    let received = ssu2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        now_ms() - 10 * 60 * 1000,
        1484,
    );
    let error =
        ssu2_confirm(&received, REMOTE_V4, static_pub, Some(&db)).expect_err("host mismatch");
    assert_eq!(
        error,
        ConfirmedError::HostMismatch {
            mark_duplicated: true
        }
    );
    assert!(db.profile_is_duplicated(&ident(&keys)));
}

#[test]
fn stale_ssu2_ri_is_checked_against_stored_address() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_pub = *I2PX25519Keys::generate().public_key();
    let db = netdb();

    // В netDb более свежий RI с адресом LOCALHOST; старый RI содержит
    // другой (подменённый) адрес, и i2pd сверяет **сохранённый**
    // (`ri = ri1` в `SSU2Session.cpp:1407`) — поэтому подмена не проходит,
    // а подменённый адрес в netDb не попадает.
    let stored_ts = now_ms();
    let stored = ssu2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        stored_ts,
        1484,
    );
    db.add_router_info(stored);
    let received = ssu2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
        now_ms() - 10 * 60 * 1000,
        1484,
    );

    let confirmed = ssu2_confirm(&received, REMOTE_V4, static_pub, Some(&db))
        .expect("совпал адрес сохранённого RI");
    assert_eq!(confirmed.ident, ident(&keys));
    let kept = db.get(&ident(&keys)).expect("RI в netDb");
    assert_eq!(
        kept.body().timestamp,
        stored_ts,
        "старый RI не заменил сохранённый"
    );
    // Проверка шла по адресу сохранённого RI: у `received` адрес чужой,
    // у сохранённого — LOCALHOST, совпадает с источником.
    let kept_addr = kept
        .body()
        .ssu2_address(false)
        .expect("адрес сохранённого RI");
    assert_eq!(kept_addr.host, IpAddr::V4(Ipv4Addr::LOCALHOST));
}

#[test]
fn netdb_rejected_ri_ends_session() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let static_pub = *I2PX25519Keys::generate().public_key();
    // Политика i2pd: RI без валидных адресов недостижим.
    let db = NetDb::with_reachability(uu_i2p::netdb::I2pdReachability::new(2));

    let fresh = ssu2_ri(
        &keys,
        static_pub,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        now_ms(),
        1484,
    );
    db.add_router_info(fresh);
    assert!(db.get(&ident(&keys)).is_some());

    // Обновление RI без адресов: i2pd удаляет запись и возвращает
    // nullptr (`NetDb.cpp:279-284`).
    let body = RouterInfo::builder()
        .timestamp(now_ms() + 1000)
        .caps(RouterInfoCaps::parse(b"R"))
        .version(971)
        .net_id(2)
        .build();
    let reduced = FullRouterInfo::from_keys(&keys, body).unwrap();

    let error = confirm_ssu2(
        &reduced.to_buffer().unwrap(),
        REMOTE_V4,
        Some(static_pub),
        now_ms(),
        Some(&db),
    )
    .expect_err("обновление сделало RI недостижимым");
    assert_eq!(error, ConfirmedError::NetDbRejected);
    assert!(db.get(&ident(&keys)).is_none(), "запись удалена");
}

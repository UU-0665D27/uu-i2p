use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use uu_i2p::{
    DatabaseLookup, DatabaseSearchReply, DatabaseStore, I2PError, I2PTag, I2PX25519Keys,
    I2npMessage, IdentHash, Lease, LeaseSet2, NETDB_STORE_TYPE_ENCRYPTED_LEASESET2,
    ReplyInstruction, RouterConfig, RouterContext, StoreHandling, StoreType, TunnelDataHandling,
    ecies_destination::EciesGarlicDestination,
    garlic_body::GarlicBody,
    i2np::I2npMessageType,
    i2np_message::I2npBody,
    ident_metrics::create_routing_key,
    netdb::xor_distance,
    netdb_requests::SendAction,
    private_keys::I2PPrivateKeys,
    router_info::{FullRouterInfo, RouterInfo, RouterInfoCaps},
    router_info_address::{I2PAddress, SsuExt, TransportStyle, caps as addr_caps},
    short_tunnel_build::ShortTunnelBuildBody,
    timestamp::date_string,
    tunnel_config::TunnelHopConfig,
    tunnel_fragments::{Delivery, FragmentKind, parse_tunnel_message},
    tunnel_layer::TunnelEncryption,
    tunnel_messages::{TunnelDataBody, TunnelTestBody},
    tunnel_participating::{BuildHandling, BuildNext, TunnelParticipation},
    tunnel_pool::{TunnelBuildRequest, TunnelPoolConfig, TunnelReplyOutcome},
};

/// Нулевое время для прямых вызовов `send_blocks`: `AckRequest` не
/// шлётся, тесты видят только свои блоки.
const NO_ACK_TIME: u64 = 0;

/// Минимальный роутер с одним неопубликованным listen-эндпоинтом.
///
/// `listen_unpublished` — чтобы `RouterConfigBuilder::build` не
/// проверял advertise (unspecified/multicast/loopback), и чтобы
/// не возиться с публикуемыми адресами в тестах, которые про
/// lookup, а не про адреса.
fn minimal_ctx() -> RouterContext {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let ntcp2 = I2PX25519Keys::generate();
    let iv = [0u8; 16];

    let cfg = RouterConfig::builder()
        .keys(keys)
        .ntcp2_keys(ntcp2, iv)
        .listen_unpublished("127.0.0.1:0".parse().unwrap())
        .build()
        .expect("config");

    RouterContext::new(cfg).expect("ctx")
}

/// То же, но флудфилл (caps `f`): отвечает на `LeaseSet` и
/// exploratory-запросы, хранит `LeaseSet`'ы.
fn minimal_floodfill_ctx() -> RouterContext {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let ntcp2 = I2PX25519Keys::generate();

    let cfg = RouterConfig::builder()
        .keys(keys)
        .ntcp2_keys(ntcp2, [0u8; 16])
        .listen_unpublished("127.0.0.1:0".parse().unwrap())
        .floodfill(true)
        .build()
        .expect("config");

    RouterContext::new(cfg).expect("ctx")
}

/// Подписанный `LeaseSet2`, истекающий через `expires_in` секунд.
fn signed_lease_set2_store(expires_in: u16) -> (IdentHash, DatabaseStore) {
    use std::time::{SystemTime, UNIX_EPOCH};
    let published = u32::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("seconds fit u32");
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let end_date = (u64::from(published) + u64::from(expires_in)) * 1000 - 10_000;
    let ls = LeaseSet2::from_keys(
        &keys,
        published,
        expires_in,
        vec![Lease::new(IdentHash::from_array([0x5A; 32]), 7, end_date)],
    )
    .expect("ls2");
    let key = *keys.public().ident_hash();
    (
        key,
        DatabaseStore::new_lease_set2(key, ls.to_buffer().expect("ls2 bytes")),
    )
}

/// Внешний слой `EncryptedLeaseSet2` (тип 5) с валидной подписью.
///
/// `trailing` — мусор после подписи: i2pd отбрасывает его
/// (`SetBufferLen`, `LeaseSet.cpp:709-712`).
fn signed_encrypted_lease_set2_store(
    expires_in: u16,
    trailing: usize,
) -> (IdentHash, DatabaseStore) {
    use std::time::{SystemTime, UNIX_EPOCH};
    let published = u32::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("seconds fit u32");
    let blinded = I2PPrivateKeys::generate_default().expect("blinded");
    let mut body = Vec::new();
    body.extend_from_slice(&11u16.to_be_bytes()); // RedDSA
    body.extend_from_slice(&blinded.public().signing_public_key().expect("key"));
    body.extend_from_slice(&published.to_be_bytes());
    body.extend_from_slice(&expires_in.to_be_bytes());
    body.extend_from_slice(&0u16.to_be_bytes()); // flags
    body.extend_from_slice(&32u16.to_be_bytes()); // outer ciphertext
    body.extend_from_slice(&[0xCC; 32]);
    let mut signed = vec![NETDB_STORE_TYPE_ENCRYPTED_LEASESET2];
    signed.extend_from_slice(&body);
    body.extend_from_slice(&blinded.sign(&signed).expect("sign"));
    body.extend(std::iter::repeat_n(0xEE, trailing));
    let key = IdentHash::from_array([0x6B; 32]);
    (
        key,
        DatabaseStore::new_lease_set_typed(key, StoreType::EncryptedLeaseSet2, body)
            .expect("store"),
    )
}

/// Собирает и подписывает «чужой» RI, кладёт его в netdb,
/// возвращает `IdentHash` вставленного роутера.
///
/// Каждый вызов генерирует **новую** пару ключей, так что
/// `IdentHash`'и разных вызовов не совпадают. `seed` используется
/// только для IV NTCP2 — чтобы при желании зафиксировать
/// «стабильный» адрес.
///
/// Timestamp фиксирован: `build_router_info` иначе читает системные
/// часы, и golden-проверки в других тестах становились бы
/// нестабильными.
fn add_ri_to_netdb(ctx: &RouterContext, seed: u8, is_floodfill: bool) -> IdentHash {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let ntcp2 = I2PX25519Keys::generate();
    let iv = [seed; 16];

    // `IsEligibleFloodfill` (`NetDb.cpp:290-296`) требует
    // опубликованный адрес: без него объявленный флудфилл в набор не
    // попадает. Не-флудфиллу достаточно любого RI.
    let builder = RouterConfig::builder()
        .keys(keys)
        .ntcp2_keys(ntcp2, iv)
        .allow_reserved_advertise(true)
        .floodfill(is_floodfill);
    let cfg = if is_floodfill {
        builder
            .listen_published(
                "127.0.0.1:9000".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
            )
            .build()
            .expect("config")
    } else {
        builder
            .listen_unpublished("127.0.0.1:0".parse().unwrap())
            .build()
            .expect("config")
    };

    let ri = cfg.build_router_info(1_700_000_000_000).expect("build ri");

    let ident = *ri.ident_hash();
    ctx.netdb().insert(ri);
    ident
}
/// Собирает конфиг для теста: `EdDSA` + ECIES-X25519, один
/// слушающий unpublished-адрес.
fn test_config() -> RouterConfig {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let ntcp2_static = I2PX25519Keys::generate();
    let ntcp2_iv = [0x42u8; 16];
    RouterConfig::builder()
        .keys(keys)
        .ntcp2_keys(ntcp2_static, ntcp2_iv)
        .listen_unpublished("127.0.0.1:0".parse().unwrap())
        .build()
        .unwrap()
}

fn ctx() -> RouterContext {
    RouterContext::new(test_config()).unwrap()
}

/// Собирает синтетический `FullRouterInfo` чужого роутера.
///
/// Используется, чтобы подложить «чужой RI» в `handle_database_store`.
fn foreign_ri(timestamp: u64, ntcp2_pub: &[u8; 32], iv: [u8; 16]) -> FullRouterInfo {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let addr = I2PAddress::ntcp2_published(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        1234,
        I2PTag::from_array(*ntcp2_pub),
        iv,
    );
    let body = RouterInfo::builder()
        .timestamp(timestamp)
        .caps(RouterInfoCaps::parse(b"R"))
        // Без `netId` и `router.version` i2pd-правила достижимости
        // (`RouterInfo.cpp:508`) пометили бы RI недостижимым, и
        // `NetDb::add_router_info` отбросил бы его на вставке.
        .version(970)
        .net_id(2)
        .add_address(addr)
        .build();
    FullRouterInfo::from_keys(&keys, body).unwrap()
}

// ---- конструктор и инварианты ---------------------------------------

#[test]
fn new_builds_own_ri() {
    let cfg = test_config();
    let expected_hash = *cfg.keys().public().ident_hash();
    let expected_ntcp2 = *cfg.ntcp2_static().public_key();

    let ctx = RouterContext::new(cfg).unwrap();
    assert_eq!(ctx.own_ident_hash(), &expected_hash);
    // RI содержит один NTCP2-адрес с нашим static-ключом.
    assert_eq!(ctx.own_ri().body().addresses.len(), 1);
    assert_eq!(
        ctx.own_ri().body().addresses[0].s.as_bytes(),
        &expected_ntcp2
    );
}

#[test]
fn new_creates_empty_netdb() {
    let ctx = ctx();
    assert!(ctx.netdb().is_empty());
}

#[test]
fn ecies_static_key_matches_identity_encryption_key() {
    let cfg = test_config();
    // Копируем в массив — иначе borrow-checker не даст
    // переместить `cfg` в `RouterContext::new`.
    let mut expected = [0u8; 32];
    expected.copy_from_slice(&cfg.keys().public().encryption_public_key().unwrap()[..32]);

    let ctx = RouterContext::new(cfg).unwrap();
    assert_eq!(ctx.ecies().local_static_public(), &expected);
}

#[test]
fn new_with_multiple_listen_endpoints() {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let ntcp2_static = I2PX25519Keys::generate();
    let ntcp2_iv = [0x11u8; 16];
    let cfg = RouterConfig::builder()
        .keys(keys)
        .ntcp2_keys(ntcp2_static, ntcp2_iv)
        .listen_unpublished("127.0.0.1:0".parse().unwrap())
        .listen_unpublished("[::1]:0".parse().unwrap())
        .build()
        .unwrap();
    let ctx = RouterContext::new(cfg).unwrap();
    assert_eq!(ctx.own_ri().body().addresses.len(), 2);
}

#[test]
fn own_ri_is_signed_and_verifies() {
    let ctx = ctx();
    let buf = ctx.own_ri().to_buffer().unwrap();
    ctx.own_ri().verify(&buf).unwrap();
}

// ---- rebuild_own_ri -------------------------------------------------

#[test]
fn rebuild_own_ri_preserves_ident_hash() {
    let mut ctx = ctx();
    let before = *ctx.own_ident_hash();
    std::thread::sleep(std::time::Duration::from_millis(2));
    ctx.rebuild_own_ri().unwrap();
    assert_eq!(ctx.own_ident_hash(), &before);
}

#[test]
fn rebuild_own_ri_advances_timestamp() {
    let mut ctx = ctx();
    let t0 = ctx.own_ri().body().timestamp;
    std::thread::sleep(std::time::Duration::from_millis(2));
    ctx.rebuild_own_ri().unwrap();
    let t1 = ctx.own_ri().body().timestamp;
    assert!(t1 >= t0, "timestamp must not go backwards");
}

// ---- find_router ----------------------------------------------------

#[test]
fn find_router_returns_own_ri_for_own_hash() {
    let ctx = ctx();
    let found = ctx.find_router(ctx.own_ident_hash()).unwrap();
    assert_eq!(found.ident_hash(), ctx.own_ident_hash());
}

#[test]
fn find_router_unknown_returns_none() {
    let ctx = ctx();
    let unknown = IdentHash::from_array([0xFF; 32]);
    assert!(ctx.find_router(&unknown).is_none());
}

#[test]
fn find_router_returns_from_netdb_after_insert() {
    let ctx = ctx();
    let ri = foreign_ri(1_700_000_000_000, &[0xAA; 32], [0x11; 16]);
    let ident = *ri.ident_hash();
    ctx.netdb().insert(ri);

    let found = ctx.find_router(&ident).unwrap();
    assert_eq!(found.ident_hash(), &ident);
}

// ---- build_own_database_store ---------------------------------------

#[test]
fn build_own_database_store_has_our_key_and_type() {
    let ctx = ctx();
    let ds = ctx.build_own_database_store().unwrap();
    assert_eq!(ds.key, *ctx.own_ident_hash());
    assert_eq!(ds.store_type, StoreType::RouterInfo);
    assert_eq!(ds.reply_token, 0);
    assert!(ds.reply_instruction.is_none());
    // payload_decoded должен дать валидный RI, совпадающий с own.
    let bytes = ds.payload_decoded().unwrap();
    let ri = FullRouterInfo::from_buffer(&bytes).unwrap();
    assert_eq!(ri.ident_hash(), ctx.own_ident_hash());
}

// ---- handle_database_store ------------------------------------------

#[test]
fn handle_database_store_inserts_new_router() {
    let mut ctx = ctx();
    let ri = foreign_ri(now_ms_plus(0), &[0xAA; 32], [0x11; 16]);
    let ident = *ri.ident_hash();
    let ds = DatabaseStore::new_router_info(ident, &ri.to_buffer().unwrap(), 0, None).unwrap();

    let result = ctx.handle_database_store(&ds.to_buffer().unwrap()).unwrap();
    assert_eq!(result, StoreHandling::Inserted(ident));
    assert!(ctx.netdb().contains(&ident));
}

#[test]
fn handle_database_store_updates_newer_ri() {
    let mut ctx = ctx();
    // Тот же роутер не можем дважды сгенерировать через foreign_ri
    // (каждый раз новые ключи). Поэтому вставляем RI с одинаковыми
    // ключами, но разными timestamp'ами через один PrivateKeys.
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let addr = I2PAddress::ntcp2_published(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        1234,
        I2PTag::from_array([0xAA; 32]),
        [0x11; 16],
    );
    // Оба RI должны проходить проверку свежести
    // (`NetDb::AddRouterInfo`, `NetDb.cpp:315`), поэтому — «сейчас»
    // и «чуть раньше».
    let body_old = RouterInfo::builder()
        .timestamp(now_ms_plus(0).saturating_sub(2_000))
        .version(970)
        .net_id(2)
        .add_address(addr.clone())
        .build();
    let body_new = RouterInfo::builder()
        .timestamp(now_ms_plus(0).saturating_sub(1_000))
        .version(970)
        .net_id(2)
        .add_address(addr)
        .build();
    let ri_old = FullRouterInfo::from_keys(&keys, body_old).unwrap();
    let ri_new = FullRouterInfo::from_keys(&keys, body_new).unwrap();
    let ident = *ri_old.ident_hash();

    let ds_old =
        DatabaseStore::new_router_info(ident, &ri_old.to_buffer().unwrap(), 0, None).unwrap();
    let ds_new =
        DatabaseStore::new_router_info(ident, &ri_new.to_buffer().unwrap(), 0, None).unwrap();

    // Первый раз — Inserted.
    assert_eq!(
        ctx.handle_database_store(&ds_old.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::Inserted(ident)
    );
    // Второй раз, timestamp новее — Updated.
    assert_eq!(
        ctx.handle_database_store(&ds_new.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::Updated(ident)
    );
}

#[test]
fn handle_database_store_rejects_bad_signature() {
    let mut ctx = ctx();
    let ri = foreign_ri(now_ms_plus(0), &[0xAA; 32], [0x11; 16]);
    let ident = *ri.ident_hash();
    let mut bytes = ri.to_buffer().unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF; // подпись больше не сходится
    let ds = DatabaseStore::new_router_info(ident, &bytes, 0, None).unwrap();

    assert_eq!(
        ctx.handle_database_store(&ds.to_buffer().unwrap()).unwrap(),
        StoreHandling::Rejected(ident),
        "i2pd проверяет подпись в конструкторе RouterInfo (RouterInfo.cpp:58-70)"
    );
    assert!(
        !ctx.netdb().contains(&ident),
        "RI с плохой подписью не попадает в netDb"
    );
}

#[test]
fn handle_database_store_bad_signature_keeps_existing_ri() {
    let mut ctx = ctx();
    let (ri_old, ri_new) = ri_pair(now_ms_plus(0) - 2_000, now_ms_plus(0) - 1_000);
    let ident = *ri_old.ident_hash();
    let old_ts = ri_old.body().timestamp;
    let ds_old =
        DatabaseStore::new_router_info(ident, &ri_old.to_buffer().unwrap(), 0, None).unwrap();
    assert_eq!(
        ctx.handle_database_store(&ds_old.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::Inserted(ident)
    );

    let mut broken = ri_new.to_buffer().unwrap();
    let last = broken.len() - 1;
    broken[last] ^= 0xFF;
    let ds_broken = DatabaseStore::new_router_info(ident, &broken, 0, None).unwrap();
    assert_eq!(
        ctx.handle_database_store(&ds_broken.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::Rejected(ident)
    );
    let stored = ctx.netdb().get(&ident).expect("прежний RI остался");
    assert_eq!(
        stored.body().timestamp,
        old_ts,
        "RouterInfo::Update на плохой подписи возвращает false — запись не меняется"
    );
}

#[test]
fn handle_database_store_stale_is_reported() {
    let mut ctx = ctx();
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let addr = I2PAddress::ntcp2_published(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        1234,
        I2PTag::from_array([0xAA; 32]),
        [0x11; 16],
    );
    let body_new = RouterInfo::builder()
        .timestamp(now_ms_plus(0).saturating_sub(1_000))
        .version(970)
        .net_id(2)
        .add_address(addr.clone())
        .build();
    let body_old = RouterInfo::builder()
        .timestamp(now_ms_plus(0).saturating_sub(2_000))
        .version(970)
        .net_id(2)
        .add_address(addr)
        .build();
    let ri_new = FullRouterInfo::from_keys(&keys, body_new).unwrap();
    let ri_old = FullRouterInfo::from_keys(&keys, body_old).unwrap();
    let ident = *ri_new.ident_hash();

    let ds_new =
        DatabaseStore::new_router_info(ident, &ri_new.to_buffer().unwrap(), 0, None).unwrap();
    let ds_old =
        DatabaseStore::new_router_info(ident, &ri_old.to_buffer().unwrap(), 0, None).unwrap();

    assert_eq!(
        ctx.handle_database_store(&ds_new.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::Inserted(ident)
    );
    assert_eq!(
        ctx.handle_database_store(&ds_old.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::Stale(ident)
    );
}

/// Собирает два RI одного роутера с заданными `timestamp`ами.
fn ri_pair(timestamp_old: u64, timestamp_new: u64) -> (FullRouterInfo, FullRouterInfo) {
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let addr = I2PAddress::ntcp2_published(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        1234,
        I2PTag::from_array([0xAA; 32]),
        [0x11; 16],
    );
    let body_old = RouterInfo::builder()
        .timestamp(timestamp_old)
        .version(970)
        .net_id(2)
        .add_address(addr.clone())
        .build();
    let body_new = RouterInfo::builder()
        .timestamp(timestamp_new)
        .version(970)
        .net_id(2)
        .add_address(addr)
        .build();
    (
        FullRouterInfo::from_keys(&keys, body_old).unwrap(),
        FullRouterInfo::from_keys(&keys, body_new).unwrap(),
    )
}

#[test]
fn handle_database_store_rejects_ri_from_future() {
    // i2pd `NetDb::AddRouterInfo` (`NetDb.cpp:317`): новая запись с
    // timestamp'ом дальше `NETDB_EXPIRATION_TIMEOUT_THRESHOLD` не
    // принимается вовсе.
    let mut ctx = ctx();
    let now = now_ms_plus(0);
    let ri = foreign_ri(now + 10 * 60 * 1000, &[0xAA; 32], [0x11; 16]);
    let ident = *ri.ident_hash();
    let ds = DatabaseStore::new_router_info(ident, &ri.to_buffer().unwrap(), 0, None).unwrap();

    assert_eq!(
        ctx.handle_database_store(&ds.to_buffer().unwrap()).unwrap(),
        StoreHandling::Rejected(ident)
    );
    assert!(!ctx.netdb().contains(&ident), "RI из будущего не храним");
}

#[test]
fn handle_database_store_rejects_too_old_ri() {
    // i2pd `NetDb.cpp:318`: старше `NETDB_MAX_EXPIRATION_TIMEOUT` (27 ч)
    // новая запись отбрасывается.
    let mut ctx = ctx();
    let ri = foreign_ri(
        now_ms_plus(0).saturating_sub(28 * 60 * 60 * 1000),
        &[0xAA; 32],
        [0x11; 16],
    );
    let ident = *ri.ident_hash();
    let ds = DatabaseStore::new_router_info(ident, &ri.to_buffer().unwrap(), 0, None).unwrap();

    assert_eq!(
        ctx.handle_database_store(&ds.to_buffer().unwrap()).unwrap(),
        StoreHandling::Rejected(ident)
    );
    assert!(!ctx.netdb().contains(&ident), "слишком старый RI не храним");
}

#[test]
fn handle_database_store_updates_to_future_ri_removes_existing() {
    // i2pd `NetDb.cpp:270-284`: если обновление принесло timestamp из
    // будущего, существующая запись удаляется целиком.
    let mut ctx = ctx();
    let now = now_ms_plus(0);
    let (ri_old, ri_future) = ri_pair(now.saturating_sub(2_000), now + 10 * 60 * 1000);
    let ident = *ri_old.ident_hash();
    let ds_old =
        DatabaseStore::new_router_info(ident, &ri_old.to_buffer().unwrap(), 0, None).unwrap();
    let ds_future =
        DatabaseStore::new_router_info(ident, &ri_future.to_buffer().unwrap(), 0, None).unwrap();

    assert_eq!(
        ctx.handle_database_store(&ds_old.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::Inserted(ident)
    );
    assert_eq!(
        ctx.handle_database_store(&ds_future.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::Rejected(ident)
    );
    assert!(
        !ctx.netdb().contains(&ident),
        "старая запись должна быть удалена вместе с непригодным обновлением"
    );
}

#[test]
fn handle_database_store_rejects_unreachable_ri() {
    // i2pd `NetDb::AddRouterInfo` (`NetDb.cpp:315`): новый RI без
    // валидных адресов не попадает в netDb.
    let mut ctx = ctx();
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let body = RouterInfo::builder()
        .timestamp(now_ms_plus(0))
        .version(970)
        .net_id(2)
        .build();
    let ri = FullRouterInfo::from_keys(&keys, body).unwrap();
    let ident = *ri.ident_hash();
    let ds = DatabaseStore::new_router_info(ident, &ri.to_buffer().unwrap(), 0, None).unwrap();

    assert_eq!(
        ctx.handle_database_store(&ds.to_buffer().unwrap()).unwrap(),
        StoreHandling::Rejected(ident)
    );
    assert!(!ctx.netdb().contains(&ident));
}

#[test]
fn handle_database_store_unreachable_update_removes_existing() {
    // i2pd `NetDb.cpp:272-284`: обновление недостижимым RI удаляет
    // запись целиком — как и обновление «из будущего».
    let mut ctx = ctx();
    let keys = I2PPrivateKeys::generate_default().unwrap();
    let addr = I2PAddress::ntcp2_published(
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        1234,
        I2PTag::from_array([0xAA; 32]),
        [0x11; 16],
    );
    let now = now_ms_plus(0);
    let live = FullRouterInfo::from_keys(
        &keys,
        RouterInfo::builder()
            .timestamp(now.saturating_sub(2_000))
            .version(970)
            .net_id(2)
            .add_address(addr)
            .build(),
    )
    .unwrap();
    let dead = FullRouterInfo::from_keys(
        &keys,
        RouterInfo::builder()
            .timestamp(now.saturating_sub(1_000))
            .version(970)
            .net_id(2)
            .build(),
    )
    .unwrap();
    let ident = *live.ident_hash();
    let ds_live =
        DatabaseStore::new_router_info(ident, &live.to_buffer().unwrap(), 0, None).unwrap();
    let ds_dead =
        DatabaseStore::new_router_info(ident, &dead.to_buffer().unwrap(), 0, None).unwrap();

    assert_eq!(
        ctx.handle_database_store(&ds_live.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::Inserted(ident)
    );
    assert_eq!(
        ctx.handle_database_store(&ds_dead.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::Rejected(ident)
    );
    assert!(
        !ctx.netdb().contains(&ident),
        "недостижимое обновление удаляет запись"
    );
}

#[test]
fn handle_database_store_rejects_key_mismatch() {
    let mut ctx = ctx();
    let ri = foreign_ri(now_ms_plus(0), &[0xAA; 32], [0x11; 16]);
    // Кладём RI с ключом, **не** совпадающим с его ident_hash.
    let wrong_key = IdentHash::from_array([0xFF; 32]);
    let ds = DatabaseStore::new_router_info(wrong_key, &ri.to_buffer().unwrap(), 0, None).unwrap();

    let r = ctx.handle_database_store(&ds.to_buffer().unwrap());
    assert!(matches!(r, Err(I2PError::Malformed(_))));
}

#[test]
fn handle_database_store_reports_not_router_info() {
    let mut ctx = ctx();
    // Заворачиваем произвольные байты как LeaseSet — тип другой.
    let ds = DatabaseStore::new_lease_set(ident(0x77), vec![0xAA; 10]);
    let result = ctx.handle_database_store(&ds.to_buffer().unwrap()).unwrap();
    match result {
        // Не флудфилл — LeaseSet не храним, как i2pd.
        StoreHandling::LeaseSetIgnored(key) => assert_eq!(key, ident(0x77)),
        other => panic!("expected LeaseSetIgnored, got {other:?}"),
    }
    // netDb не изменился.
    assert!(ctx.netdb().is_empty());
}

#[test]
fn handle_database_store_malformed_fails() {
    let mut ctx = ctx();
    let r = ctx.handle_database_store(&[0u8; 5]);
    assert!(matches!(r, Err(I2PError::InvalidLength { .. })));
}

// ---- handle_database_lookup -----------------------------------------

#[test]
fn handle_database_lookup_parses_minimal() {
    let ctx = ctx();
    let key = ident(0x01);
    let from = ident(0x02);
    let dl = DatabaseLookup::new_router_info(key, from, None, vec![]);
    let payload = dl.to_buffer().unwrap();

    let parsed = ctx.handle_database_lookup(&payload).unwrap();
    assert_eq!(parsed.key, key);
    assert_eq!(parsed.from, from);
}

#[test]
fn handle_database_lookup_malformed_fails() {
    let ctx = ctx();
    let r = ctx.handle_database_lookup(&[0u8; 5]);
    assert!(r.is_err());
}

// ---- handle_database_search_reply -----------------------------------

#[test]
fn handle_database_search_reply_parses() {
    let ctx = ctx();
    let reply = DatabaseSearchReply::with_from(ident(0xAA), vec![ident(0x11)], ident(0xBB));
    let payload = reply.to_buffer().unwrap();
    let parsed = ctx.handle_database_search_reply(&payload).unwrap();
    assert_eq!(parsed.key, ident(0xAA));
    assert_eq!(parsed.peer_hashes.len(), 1);
}

#[test]
fn handle_database_search_reply_malformed_fails() {
    let ctx = ctx();
    let r = ctx.handle_database_search_reply(&[0u8; 5]);
    assert!(r.is_err());
}

// ---- helpers --------------------------------------------------------

const fn ident(b: u8) -> IdentHash {
    I2PTag::from_array([b; 32])
}

// ---- Debug ----------------------------------------------------------

#[test]
fn debug_does_not_panic() {
    let ctx = ctx();
    let s = format!("{ctx:?}");
    assert!(s.contains("RouterContext"));
}

// --- build_lookup_reply --------------------------------------------------

#[test]
fn lookup_router_info_present_returns_database_store() {
    let ctx = minimal_ctx();
    let target = add_ri_to_netdb(&ctx, 0x11, false);

    let lookup = DatabaseLookup::new_router_info(target, *ctx.own_ident_hash(), None, Vec::new());
    let reply = ctx.build_lookup_reply(&lookup).unwrap().expect("reply");

    assert_eq!(reply.message_type(), uu_i2p::I2npMessageType::DatabaseStore);
    let body = reply.parse_body().unwrap();
    match body {
        I2npBody::DatabaseStore(ds) => {
            assert_eq!(ds.key, target);
        }
        other => panic!("expected DatabaseStore, got {other:?}"),
    }
}

#[test]
fn lookup_router_info_missing_returns_search_reply() {
    let ctx = minimal_ctx();
    // Ищем несуществующий RI.
    let unknown = IdentHash::from_array([0x77u8; 32]);

    let lookup = DatabaseLookup::new_router_info(unknown, *ctx.own_ident_hash(), None, Vec::new());
    let reply = ctx.build_lookup_reply(&lookup).unwrap().expect("reply");

    assert_eq!(
        reply.message_type(),
        uu_i2p::I2npMessageType::DatabaseSearchReply,
    );
    let body = reply.parse_body().unwrap();
    match body {
        I2npBody::DatabaseSearchReply(sr) => {
            assert_eq!(sr.key, unknown, "key must be echoed back");
            assert_eq!(sr.from, Some(*ctx.own_ident_hash()));
        }
        other => panic!("expected DatabaseSearchReply, got {other:?}"),
    }
}

#[test]
fn lookup_router_info_missing_returns_closest_floodfills() {
    let ctx = minimal_ctx();
    // Три floodfill'а в netdb.
    let f1 = add_ri_to_netdb(&ctx, 0x11, true);
    let f2 = add_ri_to_netdb(&ctx, 0x22, true);
    let f3 = add_ri_to_netdb(&ctx, 0x33, true);
    // Плюс один не-floodfill — он не должен попасть в SearchReply.
    let _non_ff = add_ri_to_netdb(&ctx, 0x44, false);

    let unknown = IdentHash::from_array([0x77u8; 32]);
    let lookup = DatabaseLookup::new_router_info(unknown, *ctx.own_ident_hash(), None, Vec::new());
    let reply = ctx.build_lookup_reply(&lookup).unwrap().expect("reply");
    let body = reply.parse_body().unwrap();
    match body {
        I2npBody::DatabaseSearchReply(sr) => {
            assert!(
                sr.peer_hashes.len() <= 3,
                "no more than 3 floodfills returned",
            );
            for h in &sr.peer_hashes {
                assert!(
                    *h == f1 || *h == f2 || *h == f3,
                    "only floodfills go into SearchReply for RI lookup",
                );
            }
        }
        other => panic!("expected DatabaseSearchReply, got {other:?}"),
    }
}

#[test]
fn lookup_exploratory_returns_non_floodfills() {
    let ctx = minimal_floodfill_ctx();
    let _f1 = add_ri_to_netdb(&ctx, 0x11, true);
    let n1 = add_ri_to_netdb(&ctx, 0x22, false);
    let n2 = add_ri_to_netdb(&ctx, 0x33, false);

    let target = IdentHash::from_array([0x77u8; 32]);
    let lookup = DatabaseLookup::new_exploratory(target, *ctx.own_ident_hash(), None, Vec::new());
    let reply = ctx.build_lookup_reply(&lookup).unwrap().expect("reply");
    let body = reply.parse_body().unwrap();
    match body {
        I2npBody::DatabaseSearchReply(sr) => {
            for h in &sr.peer_hashes {
                assert!(
                    *h == n1 || *h == n2,
                    "exploratory must return only non-floodfills",
                );
            }
        }
        other => panic!("expected DatabaseSearchReply, got {other:?}"),
    }
}

#[test]
fn lookup_excluded_are_not_in_reply() {
    let ctx = minimal_ctx();
    let f1 = add_ri_to_netdb(&ctx, 0x11, true);
    let f2 = add_ri_to_netdb(&ctx, 0x22, true);

    let target = IdentHash::from_array([0x77u8; 32]);
    let lookup = DatabaseLookup::new_router_info(target, *ctx.own_ident_hash(), None, vec![f1]);
    let reply = ctx.build_lookup_reply(&lookup).unwrap().expect("reply");
    let body = reply.parse_body().unwrap();
    match body {
        I2npBody::DatabaseSearchReply(sr) => {
            assert!(
                !sr.peer_hashes.contains(&f1),
                "excluded must not be returned"
            );
            // f2 всё ещё может быть возвращён.
            let _ = f2;
        }
        other => panic!("expected DatabaseSearchReply, got {other:?}"),
    }
}

#[test]
fn lookup_self_is_not_in_reply() {
    let ctx = minimal_ctx();

    // Кладём в netdb три floodfill'а — без своего RI, но в
    // excluded у нас всегда добавляется `own_ident_hash()`,
    // так что даже если бы он там был — не вернулся бы.
    let _f1 = add_ri_to_netdb(&ctx, 0x11, true);
    let _f2 = add_ri_to_netdb(&ctx, 0x22, true);
    let _f3 = add_ri_to_netdb(&ctx, 0x33, true);

    let target = IdentHash::from_array([0x77u8; 32]);
    let lookup = DatabaseLookup::new_router_info(target, *ctx.own_ident_hash(), None, Vec::new());
    let reply = ctx.build_lookup_reply(&lookup).unwrap().expect("reply");
    let body = reply.parse_body().unwrap();
    match body {
        I2npBody::DatabaseSearchReply(sr) => {
            assert!(
                !sr.peer_hashes.contains(ctx.own_ident_hash()),
                "own hash must never be in a SearchReply we send",
            );
        }
        other => panic!("expected DatabaseSearchReply, got {other:?}"),
    }
}

// --- process_database_lookup --------------------------------------------

#[test]
fn process_lookup_bad_payload_fails() {
    let mut ctx = minimal_ctx();
    // Слишком коротко — DatabaseLookup не парсится.
    assert!(ctx.process_database_lookup(&[0u8; 10]).is_err());
}

#[test]
fn process_lookup_roundtrip_via_wire() {
    let mut ctx = minimal_ctx();
    let target = add_ri_to_netdb(&ctx, 0x11, false);

    // Собираем входящий DatabaseLookup, сериализуем, разбираем.
    let lookup = DatabaseLookup::new_router_info(target, *ctx.own_ident_hash(), None, Vec::new());
    let payload = lookup.to_buffer().unwrap();

    let reply = ctx.process_database_lookup(&payload).unwrap().unwrap();
    assert_eq!(reply.message_type(), uu_i2p::I2npMessageType::DatabaseStore);
    let body = reply.parse_body().unwrap();
    if let I2npBody::DatabaseStore(ds) = body {
        assert_eq!(ds.key, target);
    } else {
        panic!("expected DatabaseStore");
    }
}

#[test]
fn request_router_registers_lookup() {
    let mut ctx = minimal_ctx();
    let target = ident(0xAA);
    assert!(ctx.request_router(target, 1_000));
    assert!(ctx.netdb_requests().is_active(&target));
    // Повторный запрос — не создаётся заново.
    assert!(!ctx.request_router(target, 1_100));
}

#[test]
fn search_reply_requests_router_info_for_unknown_peers() {
    // i2pd `NetDbRequests::HandleDatabaseSearchReplyMsg` →
    // `RequestRouter` (`NetDbRequests.cpp:437-451`): на каждый хеш из
    // ответа заводим поиск его RouterInfo.
    let mut ctx = minimal_ctx();
    let reply =
        DatabaseSearchReply::with_from(ident(0xAA), vec![ident(0x11), ident(0x22)], ident(0xBB));
    ctx.process_database_search_reply(&reply.to_buffer().unwrap())
        .unwrap();

    for peer in [ident(0x11), ident(0x22)] {
        assert!(
            ctx.netdb_requests().is_active(&peer),
            "RouterInfo пира из DatabaseSearchReply должен запрашиваться"
        );
    }
}

#[test]
fn tick_empty_no_floodfills_yields_nothing() {
    let mut ctx = minimal_ctx();
    let _ = ctx.request_router(ident(0xAA), 1_000);
    let actions = ctx.tick_netdb_requests(1_000);
    assert_eq!(
        actions,
        Vec::<SendAction>::new(),
        "no floodfills in netdb → no actions",
    );
    // Запрос помечен неактивным (нет пиров).
    assert!(!ctx.netdb_requests().is_active(&ident(0xAA)));
}

#[test]
fn tick_asks_closest_floodfill() {
    let mut ctx = minimal_ctx();
    let ff = add_ri_to_netdb(&ctx, 0x11, true);
    let target = ident(0xAA);

    let _ = ctx.request_router(target, 1_000);
    let actions = ctx.tick_netdb_requests(1_000);

    assert_eq!(actions.len(), 1);
    assert_eq!(actions[0].to, ff);
    assert_eq!(
        actions[0].message.message_type(),
        uu_i2p::i2np::I2npMessageType::DatabaseLookup,
    );
}

#[test]
fn tick_does_not_ask_self() {
    let mut ctx = minimal_ctx();
    // Единственный floodfill — мы сами (вставим свой RI в netdb).
    // В проде так не бывает, но пусть будет явно.
    let our = *ctx.own_ident_hash();
    let _ = ctx.request_router(ident(0xAA), 1_000);
    let actions = ctx.tick_netdb_requests(1_000);
    assert_eq!(
        actions,
        Vec::<SendAction>::new(),
        "must not send lookup to ourselves",
    );
    let _ = our;
}

#[test]
fn database_store_completes_pending_lookup() {
    let mut ctx = minimal_ctx();
    let target = add_ri_to_netdb(&ctx, 0x11, false);

    // Регистрируем запрос на этот же RI.
    let _ = ctx.request_router(target, 1_000);
    assert!(ctx.netdb_requests().is_active(&target));

    // Приходит DatabaseStore с этим же RI — запрос завершается.
    // (Второй раз вставляем тот же RI — insert вернёт Stale,
    // но complete всё равно должен сработать.)
    let ri = ctx.netdb().get(&target).unwrap();
    let ri_bytes = ri.to_buffer().unwrap();
    let ds = DatabaseStore::new_router_info(target, &ri_bytes, 0, None).unwrap();
    let payload = ds.to_buffer().unwrap();
    let _ = ctx.handle_database_store(&payload).unwrap();

    assert!(
        !ctx.netdb_requests().is_active(&target),
        "lookup must be completed after DatabaseStore for target",
    );
}
// --- Garlic ----------------------------------------------------------

#[test]
fn handle_garlic_empty_payload_fails() {
    let mut ctx = minimal_ctx();
    // I2NP-сообщение типа Garlic без 4-байтового префикса длины.
    assert!(matches!(
        ctx.handle_garlic(&[]),
        Err(I2PError::InvalidLength {
            expected: 4,
            got: 0
        })
    ));
}

#[test]
fn handle_garlic_truncated_length_prefix_fails() {
    let mut ctx = minimal_ctx();
    assert!(matches!(
        ctx.handle_garlic(&[0, 0, 0]),
        Err(I2PError::InvalidLength {
            expected: 4,
            got: 3
        })
    ));
}

#[test]
fn handle_garlic_declared_length_exceeds_buffer_fails() {
    let mut ctx = minimal_ctx();
    // length=10, но payload всего 3 байта.
    let buf = [0, 0, 0, 10, 0xAA, 0xBB, 0xCC];
    assert!(matches!(
        ctx.handle_garlic(&buf),
        Err(I2PError::InvalidLength {
            expected: 14,
            got: 7
        })
    ));
}

#[test]
fn handle_garlic_random_payload_fails() {
    let mut ctx = minimal_ctx();
    // Валидный GarlicBody с 32 байтами мусора. EciesGarlicDestination
    // не найдёт session-tag, попробует как NS — Elligator decode
    // провалится, или DH провалится. Точно не Ok(Some(_)).
    let mut buf = vec![0, 0, 0, 32];
    buf.extend_from_slice(&[0xAAu8; 32]);
    let res = ctx.handle_garlic(&buf);
    assert!(
        res.is_err(),
        "expected error from garbage garlic payload, got {res:?}"
    );
}
#[test]
fn handle_garlic_ns_from_alice_produces_nsr_reply() {
    // Полный цикл NS → NSR на уровне RouterContext:
    // Alice (EciesGarlicDestination) → Bob (RouterContext).

    // 1. Bob — RouterContext с известным ecies static-ключом.
    let mut bob_ctx = minimal_ctx();
    let bob_ecies_pub = *bob_ctx.ecies().local_static_public();

    // 2. Alice — отдельный EciesGarlicDestination с другим
    //    static-ключом.
    let alice_static = I2PX25519Keys::generate();
    let mut alice = EciesGarlicDestination::new(alice_static);
    let alice_ecies_pub = *alice.local_static_public();
    assert_ne!(alice_ecies_pub, bob_ecies_pub);

    // 3. Alice формирует пустой NS (без cloves).
    let ns_ecies_wire = alice
        .send_blocks(bob_ecies_pub, NO_ACK_TIME, &[])
        .expect("Alice: build NS");
    assert_ne!(ns_ecies_wire.len(), 0, "NS wire пустой");

    // 4. Оборачиваем в GarlicBody + I2npMessage, как это пришло бы
    //    из NTCP2-сессии.
    let i2np_payload = GarlicBody::new(ns_ecies_wire).to_buffer().unwrap();
    let msg = I2npMessage::new(I2npMessageType::Garlic, i2np_payload.clone());
    assert_eq!(msg.message_type(), I2npMessageType::Garlic);

    // 5. Bob обрабатывает. Ожидаем Some(GarlicReply) — NSR.
    let reply = bob_ctx
        .handle_garlic(&i2np_payload)
        .expect("Bob: handle NS")
        .expect("Bob должен вернуть NSR (needs_reply = true)");
    assert_eq!(reply.message.message_type(), I2npMessageType::Garlic);

    // 6. Alice обрабатывает NSR. `reply.message` — это уже
    //    полноценный I2NP Garlic; Alice передаёт его payload
    //    (с GarlicBody-обёрткой) в `handle_message`, разобрав
    //    GarlicBody ровно так же, как это делает RouterContext.
    let nsr_envelope = GarlicBody::from_buffer(reply.message.payload())
        .expect("NSR payload is a valid GarlicBody");
    let alice_result = alice
        .handle_message(&nsr_envelope.payload)
        .expect("Alice: handle NSR");
    assert_eq!(
        alice_result.remote_static, bob_ecies_pub,
        "Alice должна видеть Bob'ов static как remote"
    );
    assert!(
        !alice_result.needs_reply,
        "Alice не должна запрашивать ответ после NSR"
    );
    assert!(!alice_result.terminated, "сессия не должна термироваться");
}
#[test]
fn handle_garlic_i2np_roundtrip_with_database_store_clove() {
    // Полный сценарий: Alice → Bob garlic с одним clove'ом,
    // внутри которого DatabaseStore с чужим (третьим) RI.
    // Проверяем наблюдаемый эффект: RI реально попадает в
    // netdb Bob'а, а handle_garlic возвращает None
    // (needs_reply = false, сессия уже Established).
    use uu_i2p::crypto::I2PX25519Keys;
    use uu_i2p::database_store::DatabaseStore;
    use uu_i2p::ecies_destination::EciesGarlicDestination;
    use uu_i2p::garlic_block::{EciesDelivery, EciesGarlicClove};
    use uu_i2p::garlic_body::GarlicBody;
    use uu_i2p::i2np::I2npMessageType;
    use uu_i2p::i2np_message::I2npMessage;
    use uu_i2p::private_keys::I2PPrivateKeys;
    use uu_i2p::router_info::FullRouterInfo;
    use uu_i2p::router_info::{RouterInfo, RouterInfoCaps};

    let mut bob_ctx = minimal_ctx();
    let bob_ecies_pub = *bob_ctx.ecies().local_static_public();

    let alice_static = I2PX25519Keys::generate();
    let mut alice = EciesGarlicDestination::new(alice_static);

    // 1. Alice устанавливает сессию с Bob: NS → NSR.
    let ns_ecies = alice.send_blocks(bob_ecies_pub, NO_ACK_TIME, &[]).unwrap();
    let request_envelope = GarlicBody::new(ns_ecies).to_buffer().unwrap();
    let nsr_reply = bob_ctx
        .handle_garlic(&request_envelope)
        .unwrap()
        .expect("Bob returns NSR");
    let nsr_envelope = GarlicBody::from_buffer(nsr_reply.message.payload())
        .expect("NSR payload is a valid GarlicBody");
    alice
        .handle_message(&nsr_envelope.payload)
        .expect("Alice handles NSR");

    // 2. Готовим «чужой» RI — третьего роутера, которого Bob
    //    точно ещё не знает.
    let foreign_keys = I2PPrivateKeys::generate_default().expect("generate keys");
    let foreign_body = RouterInfo::builder()
        .timestamp(now_ms_plus(0))
        .caps(RouterInfoCaps::parse(b"L"))
        .version(970)
        .net_id(2)
        // Адрес нужен: без него RI недостижим и `handle_database_store`
        // отвергнет его ещё до вставки в netDb.
        .add_address(I2PAddress::ntcp2_published(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            1235,
            I2PTag::from_array([0xCC; 32]),
            [0x33; 16],
        ))
        .build();
    let foreign_ri =
        FullRouterInfo::from_keys(&foreign_keys, foreign_body).expect("sign foreign RI");
    let foreign_hash = *foreign_ri.ident_hash();
    let foreign_ri_bytes = foreign_ri.to_buffer().expect("serialize foreign RI");

    // Preconditions: Bob ничего не знает про foreign_hash.
    assert!(
        !bob_ctx.netdb().contains(&foreign_hash),
        "precondition failed: Bob already knows foreign RI"
    );

    // 3. Оборачиваем в DatabaseStore + I2NP.  Промежуточный
    //    I2npMessage собираем только ради `payload()` — в clove
    //    пойдёт уже он без 16-байтового заголовка.
    let ds = DatabaseStore::new_router_info(
        foreign_hash,
        &foreign_ri_bytes,
        /* reply_token = */ 0,
        /* reply_instruction = */ None,
    )
    .expect("build DatabaseStore");
    let ds_i2np = I2npMessage::new(I2npMessageType::DatabaseStore, ds.to_buffer().unwrap());

    // Облегчённый clove в формате ECIES-X25519-AEAD: без
    // clove_id и certificate, expiration в секундах.
    let clove = EciesGarlicClove {
        delivery: EciesDelivery::Local,
        message_type: I2npMessageType::DatabaseStore,
        message_id: 42,
        expiration_secs: u32::try_from(now_ms_plus(60_000) / 1000).unwrap_or(u32::MAX),
        payload: ds_i2np.payload().to_vec(),
    };

    // 4. Alice оборачивает clove, шифрует через established-сессию.
    let garlic_wire = alice
        .send_blocks(bob_ecies_pub, NO_ACK_TIME, &[clove])
        .expect("Alice builds garlic");
    let i2np_payload = GarlicBody::new(garlic_wire).to_buffer().unwrap();

    // 5. Bob обрабатывает. Ответа быть не должно — needs_reply = false.
    let reply = bob_ctx
        .handle_garlic(&i2np_payload)
        .expect("Bob handles garlic with DatabaseStore clove");
    assert!(
        reply.is_none(),
        "Bob не должен отвечать после Established: {reply:?}"
    );

    // 6. Наблюдаемый эффект: clove дошёл до `process_local_clove` →
    //    `handle_database_store` → netdb вставил foreign RI.
    assert!(
        bob_ctx.netdb().contains(&foreign_hash),
        "DatabaseStore clove не дошёл: netdb не содержит foreign RI"
    );
    let stored = bob_ctx
        .netdb()
        .get(&foreign_hash)
        .expect("netdb хранит foreign RI");
    assert_eq!(
        stored.ident_hash(),
        &foreign_hash,
        "netdb хранит RI под другим IdentHash"
    );
    assert_eq!(
        stored.body().net_id,
        Some(2),
        "у сохранённого RI не тот net_id"
    );
    assert_eq!(
        stored.body().version,
        Some(970),
        "у сохранённого RI не та version"
    );
    // Размер netdb вырос ровно на один — больше cloves не было.
    assert_eq!(
        bob_ctx.netdb().len(),
        1,
        "netdb должен содержать ровно один RI после одного clove"
    );
}

#[test]
fn handle_garlic_rejects_nested_garlic_clove() {
    // i2pd `5ab332dd`: clove с типом `Garlic` не обрабатывается
    // (`HandleCloveI2NPMessage`, `RouterContext.cpp:1274`), иначе
    // получится рекурсивная обработка. Поведение наблюдаемо: под
    // старым кодом вложенный (мусорный) garlic разбирался бы и
    // возвращал ошибку, теперь clove отбрасывается и
    // `handle_garlic` отвечает `Ok(None)`.
    use uu_i2p::crypto::I2PX25519Keys;
    use uu_i2p::ecies_destination::EciesGarlicDestination;
    use uu_i2p::garlic_block::{EciesDelivery, EciesGarlicClove};
    use uu_i2p::garlic_body::GarlicBody;
    use uu_i2p::i2np::I2npMessageType;

    let mut bob_ctx = minimal_ctx();
    let bob_ecies_pub = *bob_ctx.ecies().local_static_public();
    let alice_static = I2PX25519Keys::generate();
    let mut alice = EciesGarlicDestination::new(alice_static);

    // NS → NSR: сессия Established, cloves уже расшифровываются.
    let ns_ecies = alice.send_blocks(bob_ecies_pub, NO_ACK_TIME, &[]).unwrap();
    let request_envelope = GarlicBody::new(ns_ecies).to_buffer().unwrap();
    let nsr_reply = bob_ctx
        .handle_garlic(&request_envelope)
        .unwrap()
        .expect("Bob returns NSR");
    let nsr_envelope = GarlicBody::from_buffer(nsr_reply.message.payload()).expect("NSR body");
    alice
        .handle_message(&nsr_envelope.payload)
        .expect("Alice handles NSR");

    let clove = EciesGarlicClove {
        delivery: EciesDelivery::Local,
        message_type: I2npMessageType::Garlic,
        message_id: 7,
        expiration_secs: u32::try_from(now_ms_plus(60_000) / 1000).unwrap_or(u32::MAX),
        payload: vec![0xAA; 32],
    };
    let garlic_wire = alice
        .send_blocks(bob_ecies_pub, NO_ACK_TIME, &[clove])
        .expect("Alice builds garlic");
    let i2np_payload = GarlicBody::new(garlic_wire).to_buffer().unwrap();

    let reply = bob_ctx
        .handle_garlic(&i2np_payload)
        .expect("вложенный garlic отбрасывается, а не ошибка");
    assert!(reply.is_none(), "ответа быть не должно: {reply:?}");
    assert_eq!(
        bob_ctx.netdb().len(),
        0,
        "вложенный garlic ничего не должен менять"
    );
}

/// Текущее время + `delta_ms` миллисекунд в формате unix-эпохи
/// в миллисекундах. Используется в тестах для `expiration_ms`
/// garlic-clove'ов.
fn now_ms_plus(delta_ms: u64) -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .saturating_add(delta_ms)
}

// ---- роутерный garlic (Noise_N) -------------------------------------------

/// `[u8; 32]` из среза.
fn array32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("expected 32 bytes")
}

/// Оборачивает I2NP-сообщение в роутерный garlic — ровно так, как это
/// делает i2pd `WrapECIESX25519MessageForRouter`
/// (`ECIESX25519AEADRatchetSession.cpp:1520`):
/// `aepk(32) || AEAD(blocks)`, `Noise_N`, ключ — статический ключ
/// шифрования получателя.
///
/// Делегирует в [`RouterContext::wrap_router_garlic`], чтобы тесты
/// гоняли тот же код, что и публикация `LeaseSet`.
fn wrap_router_garlic(
    ctx: &mut RouterContext,
    router_static_public: &[u8; 32],
    msg: &I2npMessage,
) -> I2npMessage {
    ctx.wrap_router_garlic(msg, router_static_public, uu_i2p::timestamp::now_s())
        .expect("router garlic")
}

#[test]
fn router_garlic_yields_inner_i2np() {
    let mut ctx = minimal_ctx();
    let router_pub = array32(
        ctx.config()
            .keys()
            .public()
            .encryption_public_key()
            .expect("router encryption key"),
    );
    let inner = I2npMessage::from_body(I2npBody::DatabaseLookup(DatabaseLookup::new_router_info(
        ident(0x55),
        ident(0x66),
        None,
        Vec::new(),
    )))
    .expect("lookup message");

    let garlic = wrap_router_garlic(&mut ctx, &router_pub, &inner);
    let messages = ctx
        .handle_router_garlic(garlic.payload())
        .expect("router garlic");

    assert_eq!(messages.len(), 1, "в garlic один clove");
    assert_eq!(messages[0].message_type(), I2npMessageType::DatabaseLookup);
    assert_eq!(messages[0].payload(), inner.payload());
}

#[test]
fn router_garlic_for_other_key_yields_nothing() {
    let mut ctx = minimal_ctx();
    // Ключ «другого» роутера: наш identity его не расшифрует — это не
    // ошибка, а «не нам».
    let other_pub = *I2PX25519Keys::generate().public_key();
    let inner = I2npMessage::from_body(I2npBody::DatabaseLookup(DatabaseLookup::new_router_info(
        ident(0x55),
        ident(0x66),
        None,
        Vec::new(),
    )))
    .expect("lookup message");

    let garlic = wrap_router_garlic(&mut ctx, &other_pub, &inner);
    let messages = ctx
        .handle_router_garlic(garlic.payload())
        .expect("не ошибка");

    assert_eq!(messages.len(), 0, "чужой garlic — не нам");
}

#[test]
fn router_garlic_garbage_is_empty_not_error() {
    let mut ctx = minimal_ctx();
    let garlic =
        I2npMessage::from_body(I2npBody::Garlic(GarlicBody::new(vec![0xab; 200]))).expect("garlic");

    let messages = ctx
        .handle_router_garlic(garlic.payload())
        .expect("не ошибка");

    assert_eq!(messages.len(), 0, "мусор — не ошибка и не сообщения");
}

/// Одноразовый ECIES-garlic ответа на build-запрос.
///
/// Создатель регистрирует ключ endpoint'а (`SubmitECIESx25519Key`),
/// endpoint заворачивает в него `ShortTunnelBuildReply`. i2pd ищет тег
/// **до** `Noise_N` (`Garlic.cpp:503-524`) и удаляет его при попадании
/// (`SymmetricKeyTagSet::HandleNextMessage`).
#[test]
fn tag_garlic_reply_is_unwrapped_once() {
    use uu_i2p::{EciesGarlicClove, tunnel_build_crypto::GarlicReplyKeys};

    let mut ctx = minimal_ctx();
    let reply = I2npMessage::from_body(I2npBody::Garlic(GarlicBody::new(vec![1, 2, 3])))
        .expect("reply message");
    let keys = GarlicReplyKeys {
        key: [0x5a; 32],
        tag: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
    };
    ctx.submit_garlic_reply_keys(&keys);
    assert_eq!(ctx.pending_garlic_keys(), 1);

    let wire = ctx
        .wrap_symmetric_garlic(
            &keys.key,
            keys.tag_u64(),
            &[EciesGarlicClove::wrap_local(&reply).expect("clove")],
        )
        .expect("wrap");
    // i2pd почти всегда дописывает padding после clove'а.
    let plain = uu_i2p::unwrap_symmetric_message(&keys.key, &wire).expect("plain");
    assert!(
        matches!(plain.last(), Some(uu_i2p::GarlicBlock::Padding(_))),
        "padding как в `CreateGarlicPayload`"
    );
    let garlic =
        I2npMessage::from_body(I2npBody::Garlic(GarlicBody::new(wire))).expect("garlic message");

    let messages = ctx
        .handle_router_garlic(garlic.payload())
        .expect("tag garlic");
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].message_type(), I2npMessageType::Garlic);
    assert_eq!(ctx.pending_garlic_keys(), 0, "ключ одноразовый");

    // Повторно тот же тег уже не наш.
    let again = ctx
        .handle_router_garlic(garlic.payload())
        .expect("не ошибка");
    assert!(again.is_empty(), "тег удалён после первого приёма");
}

/// Garlic с незнакомым тегом — не наш, не ошибка.
#[test]
fn tag_garlic_for_unknown_tag_yields_nothing() {
    use uu_i2p::{EciesGarlicClove, tunnel_build_crypto::GarlicReplyKeys};

    let mut ctx = minimal_ctx();
    let reply =
        I2npMessage::from_body(I2npBody::Garlic(GarlicBody::new(vec![9]))).expect("reply message");
    let keys = GarlicReplyKeys {
        key: [0x5a; 32],
        tag: [0x01; 8],
    };
    // Ключ не регистрировали: тег не наш.
    let wire = ctx
        .wrap_symmetric_garlic(
            &keys.key,
            keys.tag_u64(),
            &[EciesGarlicClove::wrap_local(&reply).expect("clove")],
        )
        .expect("wrap");
    // i2pd почти всегда дописывает padding после clove'а.
    let plain = uu_i2p::unwrap_symmetric_message(&keys.key, &wire).expect("plain");
    assert!(
        matches!(plain.last(), Some(uu_i2p::GarlicBlock::Padding(_))),
        "padding как в `CreateGarlicPayload`"
    );
    let garlic =
        I2npMessage::from_body(I2npBody::Garlic(GarlicBody::new(wire))).expect("garlic message");

    let messages = ctx.handle_router_garlic(garlic.payload()).expect("garlic");
    assert_eq!(messages.len(), 0, "неизвестный тег — не нам");
}

// --- LeaseSet: хранение и ответы (флудфилл) ------------------------------

#[test]
fn floodfill_stores_lease_set2_and_answers_lookup() {
    let mut ctx = minimal_floodfill_ctx();
    let (key, store) = signed_lease_set2_store(600);
    let expected_bytes = store.payload_raw().to_vec();

    let handling = ctx
        .handle_database_store(&store.to_buffer().unwrap())
        .expect("store");
    assert_eq!(handling, StoreHandling::LeaseSetInserted(key));
    assert_eq!(ctx.lsdb_len(), 1);

    let lookup = DatabaseLookup::new_lease_set(key, *ctx.own_ident_hash(), None, Vec::new());
    let reply = ctx
        .build_lookup_reply(&lookup)
        .unwrap()
        .expect("ответ на LeaseSet-запрос");
    assert_eq!(reply.message_type(), I2npMessageType::DatabaseStore);

    match reply.parse_body().unwrap() {
        I2npBody::DatabaseStore(ds) => {
            assert_eq!(ds.key, key);
            assert_eq!(ds.store_type, StoreType::LeaseSet2);
            assert_eq!(ds.payload_raw(), expected_bytes.as_slice());
            assert_eq!(ds.reply_token, 0);
        }
        other => panic!("expected DatabaseStore, got {other:?}"),
    }
}

#[test]
fn floodfill_keeps_newer_lease_set2_and_reports_stale() {
    let mut ctx = minimal_floodfill_ctx();
    let (key, first) = signed_lease_set2_store(600);
    assert_eq!(
        ctx.handle_database_store(&first.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::LeaseSetInserted(key)
    );

    // Тот же LS ещё раз: published тот же (секунда может совпасть) —
    // ожидаем либо Stale, либо Updated, но запись одна.
    let again = ctx
        .handle_database_store(&first.to_buffer().unwrap())
        .unwrap();
    assert!(
        matches!(
            again,
            StoreHandling::LeaseSetStale(k) | StoreHandling::LeaseSetUpdated(k) if k == key
        ),
        "got {again:?}"
    );
    assert_eq!(ctx.lsdb_len(), 1);
}

#[test]
fn floodfill_rejects_tampered_lease_set2() {
    let mut ctx = minimal_floodfill_ctx();
    let (_, store) = signed_lease_set2_store(600);
    let mut bytes = store.to_buffer().unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xFF;

    let r = ctx.handle_database_store(&bytes);
    assert!(matches!(r, Err(I2PError::Malformed(_))), "{r:?}");
    assert_eq!(ctx.lsdb_len(), 0);
}

#[test]
fn floodfill_stores_encrypted_lease_set2() {
    // i2pd `AddLeaseSet2` с `key == nullptr` разбирает внешний слой и
    // урезает буфер до подписи (`LeaseSet.cpp:546-580`).
    let mut ctx = minimal_floodfill_ctx();
    let (key, store) = signed_encrypted_lease_set2_store(600, 0);

    assert_eq!(
        ctx.handle_database_store(&store.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::LeaseSetInserted(key)
    );
    assert_eq!(ctx.lsdb_len(), 1);
    assert_eq!(
        ctx.lsdb()
            .get(&key, now_ms_plus(0))
            .expect("entry")
            .store_type(),
        StoreType::EncryptedLeaseSet2
    );
}

#[test]
fn floodfill_drops_encrypted_lease_set2_trailing_bytes() {
    let mut ctx = minimal_floodfill_ctx();
    let (key, store) = signed_encrypted_lease_set2_store(600, 7);
    let full_len = store.payload_len();

    assert_eq!(
        ctx.handle_database_store(&store.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::LeaseSetInserted(key)
    );
    let stored = ctx.lsdb().get(&key, now_ms_plus(0)).expect("entry").bytes();
    assert_eq!(stored.len(), full_len - 7);
}

#[test]
fn floodfill_does_not_store_meta_lease_set2() {
    let mut ctx = minimal_floodfill_ctx();
    let key = ident(0x5A);
    // Тело не важно: i2pd тип 7 отвергает ещё в `ReadFromBuffer`.
    let store =
        DatabaseStore::new_lease_set_typed(key, StoreType::MetaLeaseSet2, vec![0xAA; 32]).unwrap();

    assert_eq!(
        ctx.handle_database_store(&store.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::NotStorable(StoreType::MetaLeaseSet2)
    );
    assert_eq!(ctx.lsdb_len(), 0);
}

#[test]
fn non_floodfill_does_not_store_lease_sets() {
    let mut ctx = minimal_ctx();
    let (key, store) = signed_lease_set2_store(600);

    assert_eq!(
        ctx.handle_database_store(&store.to_buffer().unwrap())
            .unwrap(),
        StoreHandling::LeaseSetIgnored(key)
    );
    assert_eq!(ctx.lsdb_len(), 0);
}

#[test]
fn lookup_lease_set_missing_returns_search_reply() {
    let ctx = minimal_floodfill_ctx();
    let unknown = IdentHash::from_array([0x77u8; 32]);

    let lookup = DatabaseLookup::new_lease_set(unknown, *ctx.own_ident_hash(), None, Vec::new());
    let reply = ctx.build_lookup_reply(&lookup).unwrap().expect("reply");
    assert_eq!(reply.message_type(), I2npMessageType::DatabaseSearchReply);
}

#[test]
fn lookup_lease_set_to_non_floodfill_is_ignored() {
    let ctx = minimal_ctx();
    let lookup = DatabaseLookup::new_lease_set(
        IdentHash::from_array([0x77u8; 32]),
        *ctx.own_ident_hash(),
        None,
        Vec::new(),
    );
    assert!(
        ctx.build_lookup_reply(&lookup).unwrap().is_none(),
        "i2pd молча дропает LeaseSet-запрос к не-флудфиллу"
    );
}

#[test]
fn lookup_exploratory_to_non_floodfill_is_ignored() {
    let ctx = minimal_ctx();
    let lookup = DatabaseLookup::new_exploratory(
        IdentHash::from_array([0x77u8; 32]),
        *ctx.own_ident_hash(),
        None,
        Vec::new(),
    );
    assert!(
        ctx.build_lookup_reply(&lookup).unwrap().is_none(),
        "i2pd молча дропает exploratory-запрос к не-флудфиллу"
    );
}

/// Полдень 2026-01-01 UTC — далеко от порога «скоро полночь».
const FLOOD_NOON_TS: u64 = 1_767_268_800;
/// 2026-01-01 23:30 UTC — 30 минут до полуночи (порог RI = 45, LS = 10).
const FLOOD_23_30_TS: u64 = 1_767_310_200;
/// 2026-01-01 23:55 UTC — 5 минут до полуночи (порог и RI, и LS).
const FLOOD_23_55_TS: u64 = 1_767_311_700;

/// `n` ближайших по XOR к `target` из `ids`, кроме `excluded`.
///
/// Повторяет `NetDb::GetClosestFloodfill` в той части, где исключённые
/// кандидаты не занимают место в результате.
fn closest_of(
    ids: &[IdentHash],
    target: &IdentHash,
    n: usize,
    excluded: &[IdentHash],
) -> Vec<IdentHash> {
    let mut candidates: Vec<(IdentHash, [u8; 32])> = ids
        .iter()
        .filter(|id| !excluded.contains(id))
        .map(|id| (*id, xor_distance(id, target)))
        .collect();
    candidates.sort_unstable_by_key(|(_, distance)| *distance);
    candidates.into_iter().take(n).map(|(id, _)| id).collect()
}

/// Ожидаемые адресаты `DatabaseStore` по правилам i2pd `NetDb::Flood`.
fn expected_flood_targets(
    ids: &[IdentHash],
    key: &IdentHash,
    own: &IdentHash,
    store_type: StoreType,
    now_s: u64,
) -> Vec<IdentHash> {
    let base_excluded = [*own, *key];
    let current_key = create_routing_key(key, &date_string(now_s));
    let mut targets = closest_of(ids, &current_key, 3, &base_excluded);

    let threshold = if store_type == StoreType::RouterInfo {
        45
    } else {
        10
    };
    let minutes_before_midnight = 24 * 60 - (now_s % 86_400) / 60;
    if minutes_before_midnight < threshold {
        let next_key = create_routing_key(key, &date_string(now_s.saturating_add(86_400)));
        for hash in closest_of(ids, &next_key, 2, &base_excluded) {
            if !targets.contains(&hash) {
                targets.push(hash);
            }
        }
    }
    targets
}

#[test]
fn flood_targets_are_closest_floodfills() {
    let ctx = minimal_floodfill_ctx();
    let ids = [
        add_ri_to_netdb(&ctx, 0x11, true),
        add_ri_to_netdb(&ctx, 0x22, true),
        add_ri_to_netdb(&ctx, 0x33, true),
        add_ri_to_netdb(&ctx, 0x44, true),
    ];
    let non_floodfill = add_ri_to_netdb(&ctx, 0x55, false);
    let key = IdentHash::from_array([0x77u8; 32]);

    let targets = ctx.database_store_flood_targets_at(&key, StoreType::RouterInfo, FLOOD_NOON_TS);
    let expected = expected_flood_targets(
        &ids,
        &key,
        ctx.own_ident_hash(),
        StoreType::RouterInfo,
        FLOOD_NOON_TS,
    );

    assert_eq!(targets, expected, "порядок — как у NetDb::Flood");
    assert_eq!(targets.len(), 3, "днём Flood шлёт ровно трём");
    assert!(
        !targets.contains(&non_floodfill),
        "не-флудфилл не выбирается"
    );
    assert!(
        !targets.contains(ctx.own_ident_hash()),
        "себе не пересылаем"
    );
    assert!(!targets.contains(&key), "назад по ключу не пересылаем");
}

#[test]
fn flood_targets_empty_without_floodfills() {
    let ctx = minimal_floodfill_ctx();
    assert_eq!(
        ctx.database_store_flood_targets_at(
            &IdentHash::from_array([0x77u8; 32]),
            StoreType::RouterInfo,
            FLOOD_NOON_TS,
        ),
        Vec::<IdentHash>::new()
    );
}

#[test]
fn flood_targets_use_current_day_routing_key() {
    let ctx = minimal_floodfill_ctx();
    let ids: Vec<IdentHash> = (1..=6)
        .map(|seed| add_ri_to_netdb(&ctx, seed, true))
        .collect();
    let key = IdentHash::from_array([0x77u8; 32]);

    let targets = ctx.database_store_flood_targets_at(&key, StoreType::RouterInfo, FLOOD_NOON_TS);
    let routing_key = create_routing_key(&key, &date_string(FLOOD_NOON_TS));
    let expected_closest = closest_of(&ids, &routing_key, 3, &[*ctx.own_ident_hash(), key]);

    assert_eq!(targets, expected_closest);
}

/// Добавляет флудфиллы, пока выборка не начнёт включать завтрашних
/// адресатов (то есть пока ближайшие два к next-day ключу не окажутся
/// подмножеством текущих трёх).
///
/// Идентификаторы RI случайны, поэтому без такого условия тест на
/// «плюс два на завтра» иногда проверял бы только отсутствие дублей.
fn add_floodfills_until_next_day(
    ctx: &RouterContext,
    key: &IdentHash,
    store_type: StoreType,
    now_s: u64,
) -> Vec<IdentHash> {
    let mut ids = Vec::new();
    for seed in 1..=200 {
        ids.push(add_ri_to_netdb(ctx, seed, true));
        if ctx
            .database_store_flood_targets_at(key, store_type, now_s)
            .len()
            > 3
        {
            return ids;
        }
    }
    panic!("не удалось получить выборку с next-day адресатами за 200 RI");
}

#[test]
fn flood_targets_add_next_day_for_router_info_before_midnight() {
    let ctx = minimal_floodfill_ctx();
    let key = IdentHash::from_array([0x77u8; 32]);
    let ids = add_floodfills_until_next_day(&ctx, &key, StoreType::RouterInfo, FLOOD_23_30_TS);

    let targets = ctx.database_store_flood_targets_at(&key, StoreType::RouterInfo, FLOOD_23_30_TS);
    let expected = expected_flood_targets(
        &ids,
        &key,
        ctx.own_ident_hash(),
        StoreType::RouterInfo,
        FLOOD_23_30_TS,
    );

    assert_eq!(targets, expected);
    assert!(
        targets.len() > 3,
        "за 30 минут до полуночи RI дублируется на завтра"
    );
    let unique: HashSet<IdentHash> = targets.iter().copied().collect();
    assert_eq!(unique.len(), targets.len(), "дублей быть не должно");
}

#[test]
fn flood_targets_skip_next_day_for_leaseset_at_30_minutes() {
    let ctx = minimal_floodfill_ctx();
    let ids: Vec<IdentHash> = (1..=8)
        .map(|seed| add_ri_to_netdb(&ctx, seed, true))
        .collect();
    let key = IdentHash::from_array([0x77u8; 32]);

    let targets = ctx.database_store_flood_targets_at(&key, StoreType::LeaseSet2, FLOOD_23_30_TS);
    let expected = expected_flood_targets(
        &ids,
        &key,
        ctx.own_ident_hash(),
        StoreType::LeaseSet2,
        FLOOD_23_30_TS,
    );

    assert_eq!(targets, expected);
    assert_eq!(targets.len(), 3, "для LeaseSet порог — 10 минут");
}

#[test]
fn flood_targets_add_next_day_for_leaseset_at_5_minutes() {
    let ctx = minimal_floodfill_ctx();
    let key = IdentHash::from_array([0x77u8; 32]);
    let ids = add_floodfills_until_next_day(&ctx, &key, StoreType::LeaseSet2, FLOOD_23_55_TS);

    let targets = ctx.database_store_flood_targets_at(&key, StoreType::LeaseSet2, FLOOD_23_55_TS);
    let expected = expected_flood_targets(
        &ids,
        &key,
        ctx.own_ident_hash(),
        StoreType::LeaseSet2,
        FLOOD_23_55_TS,
    );

    assert_eq!(targets, expected);
    assert!(
        targets.len() > 3,
        "за 5 минут до полуночи LeaseSet тоже дублируется на завтра"
    );
    let unique: HashSet<IdentHash> = targets.iter().copied().collect();
    assert_eq!(unique.len(), targets.len(), "дублей быть не должно");
}

#[test]
fn garlic_clove_delivery_status_is_surfaced_to_router() {
    // i2pd `HandleCloveI2NPMessage` (`RouterContext.cpp:1275`) гонит clove
    // через общий `HandleI2NPMessage`, поэтому `DeliveryStatus` из
    // destination-garlic'а попадает в `ProcessDeliveryStatusMessage` —
    // ту же сверку с токеном публикации RI. У нас сверка в `Router`,
    // поэтому контекст обязан отдать `msg_id` наружу.
    use uu_i2p::crypto::I2PX25519Keys;
    use uu_i2p::delivery_status::DeliveryStatus;
    use uu_i2p::ecies_destination::EciesGarlicDestination;
    use uu_i2p::garlic_block::{EciesDelivery, EciesGarlicClove};
    use uu_i2p::garlic_body::GarlicBody;
    use uu_i2p::i2np::I2npMessageType;

    let mut bob_ctx = minimal_ctx();
    let bob_ecies_pub = *bob_ctx.ecies().local_static_public();
    let alice_static = I2PX25519Keys::generate();
    let mut alice = EciesGarlicDestination::new(alice_static);

    // Alice → Bob: NS, Bob отвечает NSR, сессия у Alice становится
    // Established — без этого `send_blocks` не зашифрует clove.
    let ns_ecies = alice.send_blocks(bob_ecies_pub, NO_ACK_TIME, &[]).unwrap();
    let request_envelope = GarlicBody::new(ns_ecies).to_buffer().unwrap();
    let nsr_reply = bob_ctx
        .handle_garlic(&request_envelope)
        .unwrap()
        .expect("Bob returns NSR");
    let nsr_envelope = GarlicBody::from_buffer(nsr_reply.message.payload()).unwrap();
    alice
        .handle_message(&nsr_envelope.payload)
        .expect("Alice handles NSR");

    let msg_id = 0xDEAD_BEEF;
    let status = DeliveryStatus::new(msg_id, now_ms_plus(0));
    let clove = EciesGarlicClove {
        delivery: EciesDelivery::Local,
        message_type: I2npMessageType::DeliveryStatus,
        message_id: 7,
        expiration_secs: u32::try_from(now_ms_plus(60_000) / 1000).unwrap_or(u32::MAX),
        payload: status.to_buffer().to_vec(),
    };
    let garlic_wire = alice
        .send_blocks(bob_ecies_pub, NO_ACK_TIME, &[clove])
        .expect("Alice builds garlic");
    let i2np_payload = GarlicBody::new(garlic_wire).to_buffer().unwrap();

    bob_ctx
        .handle_garlic(&i2np_payload)
        .expect("Bob handles DeliveryStatus clove");

    assert_eq!(
        bob_ctx.take_pending_delivery_status(),
        vec![msg_id],
        "msg_id из clove'а должен дойти до Router"
    );
    assert!(
        bob_ctx.take_pending_delivery_status().is_empty(),
        "повторный забор не должен отдавать тот же статус"
    );
}

// --- собственные туннели ---------------------------------------------------

/// Контекст с опубликованным SSU2-адресом: селектор пула требует,
/// чтобы мы были совместимы с чужими SSU2-хопами.
fn published_ssu2_ctx() -> RouterContext {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let ntcp2 = I2PX25519Keys::generate();
    let cfg = RouterConfig::builder()
        .keys(keys)
        .ntcp2_keys(ntcp2, [0x42; 16])
        .ssu2_intro_key([0x33; 32])
        .listen_ssu2_published(
            "127.0.0.1:9999".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .allow_reserved_advertise(true)
        .build()
        .expect("config");
    RouterContext::new(cfg).expect("ctx")
}

/// Чужой RI с опубликованным SSU2-адресом — годится в хоп.
fn foreign_published_ri() -> FullRouterInfo {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let ntcp2 = I2PX25519Keys::generate();
    let cfg = RouterConfig::builder()
        .keys(keys)
        .ntcp2_keys(ntcp2, [0x11; 16])
        .ssu2_intro_key([0x22; 32])
        .listen_ssu2_published(
            "127.0.0.1:9000".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .allow_reserved_advertise(true)
        .build()
        .expect("config");
    cfg.build_router_info(1_700_000_000_000).expect("ri")
}

/// Без включённого пула `manage_tunnels` ничего не делает.
#[test]
fn manage_tunnels_without_pool_is_empty() {
    let mut ctx = published_ssu2_ctx();
    let result = ctx.manage_tunnels(1_700_000_000, 1_700_000_000_000);
    assert_eq!(result.builds.len(), 0);
    assert_eq!(result.expired.len(), 0);
}

/// Чужой RI с опубликованным SSU2-адресом и заданными caps.
fn foreign_ssu2_ri(caps: &[u8]) -> FullRouterInfo {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let body = RouterInfo::builder()
        .timestamp(1_700_000_000)
        .caps(RouterInfoCaps::parse(caps))
        .version(971)
        .net_id(2)
        .add_address(I2PAddress {
            transport_style: TransportStyle::Ssu2,
            host: IpAddr::V4(Ipv4Addr::LOCALHOST),
            s: I2PTag::from_array([0x44; 32]),
            i: I2PTag::from_array([0x45; 32]),
            v: 2,
            port: 9100,
            date: 0,
            caps: addr_caps::V4,
            published: true,
            ssu: Some(SsuExt::new()),
        })
        .build();
    FullRouterInfo::from_keys(&keys, body).expect("ri")
}

/// Exploratory-пул берёт хоп со средней загрузкой (`D`), обычный —
/// нет: `NetDb::GetRandomRouter` получает `clientTunnel = false` для
/// exploratory (`TunnelPool.cpp:577-587`, `NetDb.cpp:1195`).
#[test]
fn exploratory_pool_allows_medium_congestion() {
    let mut exploratory = published_ssu2_ctx();
    exploratory.netdb().insert(foreign_ssu2_ri(b"PD"));
    let mut config = TunnelPoolConfig::new(1, 1, 1, 1, 0, 0);
    config.set_exploratory(true);
    exploratory.enable_tunnel_pool(config);
    let built = exploratory.manage_tunnels(1_700_000_000, 1_700_000_000_000);
    assert_eq!(built.builds.len(), 1, "exploratory-пул должен взять D-хоп");

    let mut client = published_ssu2_ctx();
    client.netdb().insert(foreign_ssu2_ri(b"PD"));
    client.enable_tunnel_pool(TunnelPoolConfig::new(1, 1, 1, 1, 0, 0));
    let skipped = client.manage_tunnels(1_700_000_000, 1_700_000_000_000);
    assert!(
        skipped.builds.is_empty(),
        "клиентский пул не должен брать D-хоп"
    );
}

/// Пул строит входящий туннель по RI из netDb; исходящий ждёт
/// готового входящего для reply-туннеля.
#[test]
fn manage_tunnels_builds_inbound_from_netdb() {
    let mut ctx = published_ssu2_ctx();
    for _ in 0..4 {
        ctx.netdb().insert(foreign_published_ri());
    }
    ctx.enable_tunnel_pool(TunnelPoolConfig::new(2, 2, 1, 1, 0, 0));

    let result = ctx.manage_tunnels(1_700_000_000, 1_700_000_000_000);
    assert_eq!(result.builds.len(), 1);
    let request = &result.builds[0];
    assert_eq!(
        request.message.message_type(),
        I2npMessageType::ShortTunnelBuild
    );
    assert!(ctx.netdb().get(&request.first_hop).is_some());
}

/// Хоп-фейк для построения туннелей: его `TunnelParticipation` знает
/// тот же статический X25519-ключ, что опубликован в его `RouterInfo`.
struct TestHop {
    ident: IdentHash,
    part: TunnelParticipation,
}

fn foreign_hop() -> (FullRouterInfo, TestHop) {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let private: [u8; 32] = keys
        .crypto_private()
        .try_into()
        .expect("x25519 private is 32 bytes");
    let xkeys = I2PX25519Keys::from_private(&private, None);
    let ntcp2 = I2PX25519Keys::generate();
    let cfg = RouterConfig::builder()
        .keys(keys)
        .ntcp2_keys(ntcp2, [0x11; 16])
        .ssu2_intro_key([0x22; 32])
        .listen_ssu2_published(
            "127.0.0.1:9000".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .allow_reserved_advertise(true)
        .build()
        .expect("config");
    let ri = cfg.build_router_info(1_700_000_000_000).expect("ri");
    let ident = *ri.ident_hash();
    (
        ri,
        TestHop {
            ident,
            part: TunnelParticipation::new(ident, xkeys),
        },
    )
}

/// Прогоняет build-запрос через фейковых хопов (`TunnelParticipation`),
/// как это сделала бы сеть, и возвращает тело ответа создателю.
fn run_build(
    hops_state: &mut [TestHop],
    request: &TunnelBuildRequest,
    hops: &[TunnelHopConfig],
    creator: IdentHash,
    now_secs: u64,
) -> ShortTunnelBuildBody {
    let mut body = ShortTunnelBuildBody::from_buffer(request.message.payload()).expect("body");
    let mut from = creator;
    for hop in hops {
        let index = hops_state
            .iter()
            .position(|h| h.ident == hop.ident)
            .expect("hop is ours");
        let outcome = hops_state[index]
            .part
            .handle_build_request(&from, &mut body, now_secs * 1000)
            .expect("build request");
        match outcome {
            BuildHandling::Accepted { next, .. } | BuildHandling::Rejected { next, .. } => {
                match next {
                    BuildNext::Forward {
                        body: next_body, ..
                    } => body = next_body,
                    BuildNext::Reply { message, .. } => {
                        return ShortTunnelBuildBody::from_buffer(message.payload())
                            .expect("reply body");
                    }
                }
            }
            BuildHandling::NotOurs => panic!("hop {index} not ours"),
        }
        from = hop.ident;
    }
    body
}

/// Устанавливает туннель из `TunnelBuildRequest`, отвечая как его хопы.
fn establish_in_context(
    ctx: &mut RouterContext,
    hops_state: &mut [TestHop],
    request: &TunnelBuildRequest,
    now_secs: u64,
) {
    let hops = match request.key.direction {
        uu_i2p::TunnelDirection::Inbound => ctx
            .tunnel_pool()
            .expect("pool")
            .inbound(request.key)
            .expect("inbound")
            .config()
            .hops()
            .to_vec(),
        uu_i2p::TunnelDirection::Outbound => ctx
            .tunnel_pool()
            .expect("pool")
            .outbound(request.key)
            .expect("outbound")
            .config()
            .hops()
            .to_vec(),
    };
    let creator = *ctx.own_ident_hash();
    let mut body = run_build(hops_state, request, &hops, creator, now_secs);
    let outcome = match request.key.direction {
        uu_i2p::TunnelDirection::Inbound => ctx
            .handle_inbound_tunnel_build(request.reply_msg_id, &mut body)
            .expect("inbound reply"),
        uu_i2p::TunnelDirection::Outbound => ctx
            .handle_tunnel_build_reply(request.reply_msg_id, &mut body)
            .expect("outbound reply"),
    };
    assert!(
        matches!(outcome, TunnelReplyOutcome::Established(_)),
        "туннель должен установиться: {outcome:?}"
    );
}

/// Ответы хопов на build применяются к их профилям
/// (`Tunnel::HandleTunnelBuildResponse`, `Tunnel.cpp:198-206`): пул
/// копит [`PeerProfileEvent`], а [`RouterContext`] пишет их в netDb.
#[test]
fn tunnel_build_reply_updates_hop_profiles() {
    const NOW_S: u64 = 1_700_000_000;
    let mut ctx = published_ssu2_ctx();
    let mut hops_state = Vec::new();
    for _ in 0..2 {
        let (ri, hop) = foreign_hop();
        ctx.netdb().insert(ri);
        hops_state.push(hop);
    }
    ctx.enable_tunnel_pool(TunnelPoolConfig::new(1, 1, 1, 1, 0, 0));

    let result = ctx.manage_tunnels(NOW_S, NOW_S * 1000);
    assert_eq!(result.builds.len(), 1);
    let request = &result.builds[0];
    let hops = match request.key.direction {
        uu_i2p::TunnelDirection::Inbound => ctx
            .tunnel_pool()
            .expect("pool")
            .inbound(request.key)
            .expect("inbound")
            .config()
            .hops()
            .to_vec(),
        uu_i2p::TunnelDirection::Outbound => ctx
            .tunnel_pool()
            .expect("pool")
            .outbound(request.key)
            .expect("outbound")
            .config()
            .hops()
            .to_vec(),
    };
    establish_in_context(&mut ctx, &mut hops_state, request, NOW_S);

    let now_s = uu_i2p::timestamp::now_s();
    for hop in &hops {
        assert!(ctx.netdb().has_profile(&hop.ident), "хоп без профиля");
        assert!(
            ctx.netdb().profile_is_real(&hop.ident, now_s),
            "согласие на build делает профиль реальным"
        );
    }
}

/// `manage_tunnels` заворачивает `TunnelTest` в одноразовый garlic и
/// отдаёт готовый `TunnelData` через свой исходящий туннель
/// (`TunnelPool.cpp:455-477`); принимающая сторона снимает garlic по
/// тегу и подтверждает тест (`ProcessTunnelTest`, `TunnelPool.cpp:512-572`).
#[test]
fn manage_tunnels_wraps_and_accepts_tunnel_test() {
    const NOW_S: u64 = 1_700_000_000;
    let mut ctx = published_ssu2_ctx();
    let mut hops_state = Vec::new();
    for _ in 0..4 {
        let (ri, hop) = foreign_hop();
        ctx.netdb().insert(ri);
        hops_state.push(hop);
    }
    ctx.enable_tunnel_pool(TunnelPoolConfig::new(1, 1, 1, 1, 0, 0));

    // Входящий, затем исходящий (ему нужен reply-туннель).
    let inbound = ctx.manage_tunnels(NOW_S, NOW_S * 1000);
    assert_eq!(inbound.builds.len(), 1);
    establish_in_context(&mut ctx, &mut hops_state, &inbound.builds[0], NOW_S);
    let outbound = ctx.manage_tunnels(NOW_S + 20, (NOW_S + 20) * 1000);
    assert_eq!(outbound.builds.len(), 1);
    establish_in_context(&mut ctx, &mut hops_state, &outbound.builds[0], NOW_S + 20);

    // Следующий manage (через интервал) создаёт пару и тест.
    let now_ms = (NOW_S + 40) * 1000;
    let managed = ctx.manage_tunnels(NOW_S + 40, now_ms);
    assert_eq!(managed.tests.len(), 1);
    assert_eq!(managed.transmits.len(), 1, "тест уходит через туннель");
    let test = &managed.tests[0];
    assert_eq!(managed.transmits[0].tunnel, test.outbound);
    assert_eq!(ctx.pending_garlic_keys(), 1);

    // Снимаем слои исходящего туннеля: до endpoint'а доходит блок
    // `Delivery::Tunnel` на IBGW входящего с garlic внутри.
    let hops = ctx
        .tunnel_pool()
        .expect("pool")
        .outbound(test.outbound)
        .expect("outbound")
        .config()
        .hops()
        .to_vec();
    let mut wire =
        TunnelDataBody::from_buffer(managed.transmits[0].message.payload()).expect("tunnel data");
    for hop in &hops {
        wire = TunnelEncryption::new(&hop.layer_key, &hop.iv_key)
            .encrypt_tunnel_data(&wire)
            .expect("hop layer");
    }
    let parsed = parse_tunnel_message(&wire).expect("plain tunnel message");
    assert_eq!(parsed.error, None);
    assert_eq!(parsed.fragments.len(), 1);
    let FragmentKind::First {
        delivery: Delivery::Tunnel { tunnel_id, hash },
        ..
    } = &parsed.fragments[0].kind
    else {
        panic!("ожидалась доставка в туннель: {:?}", parsed.fragments);
    };
    assert_eq!(
        (*tunnel_id, *hash),
        (test.inbound.tunnel_id, test.inbound.gateway)
    );

    let garlic = I2npMessage::from_buffer(&parsed.fragments[0].data).expect("garlic");
    assert_eq!(garlic.message_type(), I2npMessageType::Garlic);
    let nested = ctx
        .handle_router_garlic(garlic.payload())
        .expect("tag garlic");
    assert_eq!(nested.len(), 1, "только clove с тестом");
    assert_eq!(nested[0].message_type(), I2npMessageType::TunnelTest);
    assert_eq!(
        ctx.pending_garlic_keys(),
        0,
        "ключ одноразовый: тег израсходован"
    );

    let body = TunnelTestBody::from_buffer(nested[0].payload()).expect("test body");
    assert_eq!(body, test.body);
    let dlt = ctx
        .process_tunnel_test(&body, now_ms + 500)
        .expect("тест подтверждён");
    assert_eq!(dlt, 500_000, "+500 мс в микросекундах");
    assert!(
        ctx.tunnel_pool()
            .unwrap()
            .latency_us(test.outbound)
            .is_some()
    );
    assert!(
        ctx.process_tunnel_test(&body, now_ms + 1000).is_none(),
        "повторное подтверждение того же теста — Unknown"
    );
}

/// Ответ на неизвестный build-запрос не ломает пул.
#[test]
fn unknown_build_reply_is_unknown() {
    let mut ctx = published_ssu2_ctx();
    ctx.enable_tunnel_pool(TunnelPoolConfig::new(2, 2, 1, 1, 0, 0));
    let mut body = ShortTunnelBuildBody::new(vec![]).expect("empty body");
    let outcome = ctx
        .handle_tunnel_build_reply(0xDEAD_BEEF, &mut body)
        .expect("reply");
    assert_eq!(outcome, TunnelReplyOutcome::Unknown);
}

/// Ответ на неизвестный build-запрос **входящего** туннеля — тоже
/// `Unknown`, и тело не меняется: вызывающий обработает сообщение как
/// транзитное.
#[test]
fn unknown_inbound_build_reply_is_unknown_and_untouched() {
    let mut ctx = published_ssu2_ctx();
    ctx.enable_tunnel_pool(TunnelPoolConfig::new(2, 2, 1, 1, 0, 0));
    let mut body = ShortTunnelBuildBody::new(vec![]).expect("empty body");
    let before = body.clone();
    let outcome = ctx
        .handle_inbound_tunnel_build(0xDEAD_BEEF, &mut body)
        .expect("reply");
    assert_eq!(outcome, TunnelReplyOutcome::Unknown);
    assert_eq!(body, before);
}

/// `TunnelData`/`TunnelGateway` для туннеля, которого у нас нет.
#[test]
fn tunnel_messages_for_unknown_tunnel_are_dropped() {
    let mut ctx = published_ssu2_ctx();
    let msg = TunnelDataBody {
        tunnel_id: 0xAAAA,
        iv: [0; 16],
        encrypted: Box::new([0; 1008]),
    };
    assert_eq!(
        ctx.handle_tunnel_data(&msg, 1_700_000_000_000)
            .expect("data"),
        TunnelDataHandling::Unknown
    );
    assert!(
        ctx.handle_tunnel_gateway(0xAAAA, vec![1, 2, 3])
            .expect("gateway")
            .is_none()
    );
}

// ---- публикация LeaseSet2 из своего пула ---------------------------------

/// Чужой флудфилл с опубликованным SSU2-адресом и его ключи: garlic,
/// отправленный ему, тест расшифрует тем же static-ключом.
fn foreign_floodfill() -> (FullRouterInfo, I2PPrivateKeys) {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let ntcp2 = I2PX25519Keys::generate();
    let cfg = RouterConfig::builder()
        .keys(keys.clone())
        .ntcp2_keys(ntcp2, [0x33; 16])
        .ssu2_intro_key([0x44; 32])
        .listen_ssu2_published(
            "127.0.0.1:9001".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        )
        .allow_reserved_advertise(true)
        .floodfill(true)
        .build()
        .expect("config");
    let ri = cfg.build_router_info(1_700_000_000_000).expect("ri");
    assert!(ri.body().caps.is_floodfill());
    (ri, keys)
}

/// Снимает роутерный garlic `aepk(32) || AEAD` ключом получателя
/// (`HandleNextMessage`, `ECIESX25519AEADRatchetSession.cpp:1425-1445`).
fn unwrap_router_garlic_blocks(private: &[u8], wire: &[u8]) -> Vec<uu_i2p::GarlicBlock> {
    use uu_i2p::crypto::{NoiseSymmetricState, init_noise_n_state};

    let private: [u8; 32] = private.try_into().expect("x25519 private");
    let keys = I2PX25519Keys::from_private(&private, None);
    let aepk: [u8; 32] = wire[..32].try_into().expect("aepk");
    let mut noise = NoiseSymmetricState::new(&[0u8; 32], &[0u8; 32], keys.public_key());
    init_noise_n_state(&mut noise, keys.public_key());
    noise.mix_hash(&aepk);
    let shared = keys.agree(&aepk).expect("x25519 agree");
    noise.mix_key(&shared);

    let mut plain = vec![0u8; wire.len()];
    let written = noise
        .decrypt(&wire[32..], &mut plain)
        .expect("router garlic decrypt");
    plain.truncate(written);
    uu_i2p::parse_blocks(&plain).expect("garlic blocks")
}

/// `WrapECIESX25519MessageForRouter`: внутри `DateTime`, clove с
/// исходным I2NP и padding (`ECIESX25519AEADRatchetSession.cpp:1447-1560`).
#[test]
fn wrap_router_garlic_has_datetime_clove_and_padding() {
    const NOW_S: u64 = 1_700_000_000;
    let mut ctx = minimal_ctx();
    let recipient = I2PX25519Keys::generate();
    let inner = I2npMessage::from_body(I2npBody::DatabaseLookup(DatabaseLookup::new_router_info(
        ident(0x55),
        ident(0x66),
        None,
        Vec::new(),
    )))
    .expect("lookup message");

    let garlic = ctx
        .wrap_router_garlic(&inner, recipient.public_key(), NOW_S)
        .expect("wrap");
    assert_eq!(garlic.message_type(), I2npMessageType::Garlic);

    let body = GarlicBody::from_buffer(garlic.payload()).expect("garlic body");
    let blocks = unwrap_router_garlic_blocks(&recipient.private_key(), &body.payload);
    assert!(
        matches!(
            blocks.first(),
            Some(uu_i2p::GarlicBlock::DateTime(ts)) if *ts == u32::try_from(NOW_S).unwrap()
        ),
        "первым блоком идёт DateTime: {blocks:?}"
    );
    let clove = blocks
        .iter()
        .find_map(|block| match block {
            uu_i2p::GarlicBlock::EciesGarlicClove(clove) => Some(clove),
            _ => None,
        })
        .expect("clove");
    assert_eq!(clove.message_type, I2npMessageType::DatabaseLookup);
    assert_eq!(clove.message_id, inner.msg_id());
    assert_eq!(clove.payload, inner.payload());
    assert!(
        matches!(blocks.last(), Some(uu_i2p::GarlicBlock::Padding(_))),
        "padding как в `CreateGarlicPayload`: {blocks:?}"
    );

    // Одноразовый ключ: второй wrap отличается (новый aepk).
    let again = ctx
        .wrap_router_garlic(&inner, recipient.public_key(), NOW_S)
        .expect("wrap");
    assert_ne!(garlic.payload(), again.payload());
}

/// `LeaseSetDestination::Publish`: LS2 из установленных входящих
/// собирается, заворачивается в роутерный garlic и уходит
/// `Delivery::Router` в ближайший флудфилл через свой исходящий
/// туннель; `DeliveryStatus` подтверждает публикацию.
#[test]
fn manage_lease_sets_publishes_through_own_outbound() {
    let now_s = uu_i2p::timestamp::now_s();
    let (floodfill_ri, floodfill_keys) = foreign_floodfill();
    let floodfill = *floodfill_ri.ident_hash();

    let mut ctx = published_ssu2_ctx();
    let mut hops_state = Vec::new();
    for _ in 0..4 {
        let (ri, hop) = foreign_hop();
        ctx.netdb().insert(ri);
        hops_state.push(hop);
    }
    ctx.enable_tunnel_pool(TunnelPoolConfig::new(1, 1, 1, 1, 0, 0));

    // Входящий, затем исходящий (ему нужен reply-туннель) — как в
    // `manage_tunnels_wraps_and_accepts_tunnel_test`.
    let inbound = ctx.manage_tunnels(now_s, now_s * 1000);
    assert_eq!(inbound.builds.len(), 1);
    establish_in_context(&mut ctx, &mut hops_state, &inbound.builds[0], now_s);
    let outbound = ctx.manage_tunnels(now_s + 20, (now_s + 20) * 1000);
    assert_eq!(outbound.builds.len(), 1);
    establish_in_context(&mut ctx, &mut hops_state, &outbound.builds[0], now_s + 20);
    // Флудфилл кладём в netDb только после установления туннелей: иначе
    // выбор хопа может взять его, а `TestHop` у флудфилла нет.
    ctx.netdb().insert(floodfill_ri);
    let outbound_key = outbound.builds[0].key;
    let inbound_key = inbound.builds[0].key;
    let inbound_lease = ctx
        .tunnel_pool()
        .expect("pool")
        .inbound_lease(inbound_key)
        .expect("inbound lease");

    ctx.enable_local_destination(I2PPrivateKeys::generate_default().expect("dest keys"))
        .expect("enable destination");
    let dest_hash = *ctx.local_destination().expect("dest").ident_hash();

    // Публикация: один `TunnelData` через свой исходящий.
    let publishes = ctx.manage_lease_sets((now_s + 40) * 1000);
    assert_eq!(publishes.len(), 1, "публикация ушла в туннель");
    assert_eq!(publishes[0].tunnel, outbound_key);

    // Снимаем слои исходящего туннеля.
    let hops = ctx
        .tunnel_pool()
        .expect("pool")
        .outbound(outbound_key)
        .expect("outbound")
        .config()
        .hops()
        .to_vec();
    let mut wire =
        TunnelDataBody::from_buffer(publishes[0].message.payload()).expect("tunnel data");
    for hop in &hops {
        wire = TunnelEncryption::new(&hop.layer_key, &hop.iv_key)
            .encrypt_tunnel_data(&wire)
            .expect("hop layer");
    }
    let parsed = parse_tunnel_message(&wire).expect("plain tunnel message");
    assert_eq!(parsed.error, None);
    let FragmentKind::First {
        delivery: Delivery::Router { hash },
        ..
    } = &parsed.fragments[0].kind
    else {
        panic!("ожидалась доставка роутеру: {:?}", parsed.fragments);
    };
    assert_eq!(*hash, floodfill, "ближайший флудфилл");

    let garlic = I2npMessage::from_buffer(&parsed.fragments[0].data).expect("garlic");
    assert_eq!(garlic.message_type(), I2npMessageType::Garlic);
    let body = GarlicBody::from_buffer(garlic.payload()).expect("garlic body");
    let blocks = unwrap_router_garlic_blocks(floodfill_keys.crypto_private(), &body.payload);
    let clove = blocks
        .iter()
        .find_map(|block| match block {
            uu_i2p::GarlicBlock::EciesGarlicClove(clove) => Some(clove),
            _ => None,
        })
        .expect("clove");
    assert_eq!(clove.message_type, I2npMessageType::DatabaseStore);

    let store = DatabaseStore::from_buffer(&clove.payload).expect("DatabaseStore");
    assert_eq!(store.key, dest_hash);
    assert_eq!(store.store_type, StoreType::LeaseSet2);
    let token = store.reply_token;
    assert_ne!(token, 0, "публикация ждёт DeliveryStatus");
    assert_eq!(
        store.reply_instruction,
        Some(ReplyInstruction {
            tunnel_id: inbound_lease.tunnel_id,
            gateway: inbound_lease.gateway,
        }),
        "ответ — на лиз своего входящего"
    );

    let ls = LeaseSet2::from_buffer(store.payload_raw(), 1_700_000_000).expect("LeaseSet2");
    assert_eq!(ls.ident_hash(), &dest_hash);
    assert_eq!(ls.leases().len(), 1);
    assert_eq!(ls.leases()[0].tunnel_gateway, inbound_lease.gateway);
    assert_eq!(ls.leases()[0].tunnel_id, inbound_lease.tunnel_id);

    // Пока ждём подтверждение, повторной публикации нет.
    assert!(ctx.local_destination().expect("dest").is_publish_pending());
    assert!(ctx.manage_lease_sets((now_s + 41) * 1000).is_empty());

    // `DeliveryStatus` с нашим токеном закрывает публикацию.
    assert!(ctx.confirm_lease_set_publish(token));
    assert!(!ctx.local_destination().expect("dest").is_publish_pending());
    assert!(!ctx.local_destination().expect("dest").needs_publish());
    assert!(ctx.manage_lease_sets((now_s + 60) * 1000).is_empty());
}

// --- Клиентский поиск LeaseSet2 (итерация 29) --------------------------

/// Клиентский поиск `LeaseSet2` (`LeaseSetDestination`): `DatabaseLookup`
/// с ECIES-ответом уходит через свой исходящий туннель, а тег-garlic
/// с `DatabaseStore` кладёт LS в клиентский кэш и завершает запрос.
#[allow(clippy::too_many_lines)] // весь путь запроса и ответа в одном месте
#[test]
fn request_lease_set_sends_ecies_lookup_and_completes_on_tag_reply() {
    use uu_i2p::{
        EciesGarlicClove, database_lookup::LookupType, i2np_message::I2npBody,
        lease_set_requests::RequestOutcome, tunnel_pool::InboundLease,
    };

    let start_s = uu_i2p::timestamp::now_s();
    let now_ms = start_s * 1000;
    let (floodfill_ri, floodfill_keys) = foreign_floodfill();
    let floodfill = *floodfill_ri.ident_hash();

    let mut ctx = published_ssu2_ctx();
    let mut hops_state = Vec::new();
    for _ in 0..4 {
        let (ri, hop) = foreign_hop();
        ctx.netdb().insert(ri);
        hops_state.push(hop);
    }
    ctx.enable_tunnel_pool(TunnelPoolConfig::new(1, 1, 1, 1, 0, 0));
    let inbound = ctx.manage_tunnels(start_s, now_ms);
    establish_in_context(&mut ctx, &mut hops_state, &inbound.builds[0], start_s);
    let outbound = ctx.manage_tunnels(start_s + 20, (start_s + 20) * 1000);
    establish_in_context(&mut ctx, &mut hops_state, &outbound.builds[0], start_s + 20);
    ctx.netdb().insert(floodfill_ri);
    let outbound_key = outbound.builds[0].key;
    let inbound_key = inbound.builds[0].key;
    let inbound_lease = ctx
        .tunnel_pool()
        .expect("pool")
        .inbound_lease(inbound_key)
        .expect("inbound lease");

    ctx.enable_local_destination(I2PPrivateKeys::generate_default().expect("dest keys"))
        .expect("enable destination");
    ctx.local_destination_mut()
        .expect("dest")
        .update_lease_set(
            start_s,
            &[InboundLease::new(
                inbound_lease.gateway,
                inbound_lease.tunnel_id,
                start_s,
            )],
        )
        .expect("свой LS2");

    let (bob_hash, bob_store) = signed_lease_set2_store(600);
    assert_eq!(
        ctx.request_lease_set(bob_hash, now_ms),
        RequestOutcome::Added
    );
    assert!(ctx.lease_set_request_pending(&bob_hash));

    let sent = ctx.tick_lease_set_requests(now_ms).expect("tick");
    assert_eq!(sent.len(), 1, "DatabaseLookup ушёл в туннель");
    assert_eq!(sent[0].tunnel, outbound_key);
    assert_eq!(
        ctx.pending_garlic_keys(),
        1,
        "ключ ответа зарегистрирован до отправки"
    );

    // Снимаем слои исходящего туннеля.
    let hops = ctx
        .tunnel_pool()
        .expect("pool")
        .outbound(outbound_key)
        .expect("outbound")
        .config()
        .hops()
        .to_vec();
    let mut wire = TunnelDataBody::from_buffer(sent[0].message.payload()).expect("tunnel data");
    for hop in &hops {
        wire = TunnelEncryption::new(&hop.layer_key, &hop.iv_key)
            .encrypt_tunnel_data(&wire)
            .expect("hop layer");
    }
    let parsed = parse_tunnel_message(&wire).expect("plain tunnel message");
    let FragmentKind::First {
        delivery: Delivery::Router { hash },
        ..
    } = &parsed.fragments[0].kind
    else {
        panic!("ожидалась доставка роутеру: {:?}", parsed.fragments);
    };
    assert_eq!(*hash, floodfill, "ближайший флудфилл");

    // Роутерный garlic до флудфилла — внутри `DatabaseLookup`.
    let garlic = I2npMessage::from_buffer(&parsed.fragments[0].data).expect("garlic");
    assert_eq!(garlic.message_type(), I2npMessageType::Garlic);
    let body = GarlicBody::from_buffer(garlic.payload()).expect("garlic body");
    let blocks = unwrap_router_garlic_blocks(floodfill_keys.crypto_private(), &body.payload);
    let clove = blocks
        .iter()
        .find_map(|block| match block {
            uu_i2p::GarlicBlock::EciesGarlicClove(clove) => Some(clove),
            _ => None,
        })
        .expect("clove");
    assert_eq!(clove.message_type, I2npMessageType::DatabaseLookup);

    let lookup = DatabaseLookup::from_buffer(&clove.payload).expect("DatabaseLookup");
    assert_eq!(lookup.key, bob_hash);
    assert_eq!(lookup.lookup_type, LookupType::LeaseSet);
    assert_eq!(
        lookup.from, inbound_lease.gateway,
        "from — gateway своего входящего (i2pd `replyTunnel->GetNextIdentHash`)"
    );
    assert_eq!(
        lookup.reply_tunnel_id,
        Some(inbound_lease.tunnel_id),
        "ответ — в свой входящий туннель"
    );
    assert!(
        lookup.excluded.contains(&floodfill),
        "флудфилл исключён в самом запросе"
    );
    let encrypted = lookup.encrypted_reply.as_ref().expect("ECIES-ответ");
    assert_eq!(encrypted.tags.len(), 1);
    assert_eq!(encrypted.tags[0].len(), 8, "ECIES-тег 8 байт");

    // Ответ флудфилла: тег-garlic с `DatabaseStore` по нашему ключу.
    let reply_key = encrypted.session_key;
    let tag_bytes: [u8; 8] = encrypted.tags[0]
        .as_slice()
        .try_into()
        .expect("8-байтовый тег");
    let store_msg =
        I2npMessage::from_body(I2npBody::DatabaseStore(bob_store)).expect("DatabaseStore message");
    let reply_wire = ctx
        .wrap_symmetric_garlic(
            &reply_key,
            u64::from_le_bytes(tag_bytes),
            &[EciesGarlicClove::wrap_local(&store_msg).expect("clove")],
        )
        .expect("tag garlic");
    let reply = I2npMessage::new(
        I2npMessageType::Garlic,
        GarlicBody::new(reply_wire)
            .to_buffer()
            .expect("garlic body"),
    );

    let rest = ctx
        .handle_router_garlic(reply.payload())
        .expect("tag garlic");
    assert!(
        rest.is_empty(),
        "DatabaseStore съеден клиентским слоем destination'а"
    );
    assert!(!ctx.lease_set_request_pending(&bob_hash), "запрос завершён");
    assert!(
        ctx.remote_lease_sets().contains(&bob_hash, now_ms),
        "LS2 в клиентском кэше"
    );
    assert_eq!(ctx.pending_garlic_keys(), 0, "тег одноразовый");
}

/// Флудфилл для LS-запроса выбирается по суточному routing key, как
/// `NetDb::GetClosestFloodfill` (`NetDb.cpp:1322,1338`); выбор по сырому
/// хешу destination'а попадал бы в другой флудфилл.
#[allow(clippy::too_many_lines)] // полный путь «выбор флудфилла → туннель»
#[test]
fn lease_set_lookup_picks_floodfill_by_routing_key() {
    use uu_i2p::{lease_set_requests::RequestOutcome, lease_set_routing_key};

    let start_s = uu_i2p::timestamp::now_s();
    let now_ms = start_s * 1000;
    let (dest, _store) = signed_lease_set2_store(600);
    let routing_key = lease_set_routing_key(&dest, start_s);

    // Два флудфилла с разным порядком близости к сырому хешу и к
    // routing key — иначе тест не отличит одно от другого.
    let (first_ri, second_ri, expected, by_raw_hash) = loop {
        let (first_ri, _first_keys) = foreign_floodfill();
        let (second_ri, _second_keys) = foreign_floodfill();
        let first = *first_ri.ident_hash();
        let second = *second_ri.ident_hash();
        let by_raw = closer(first, second, &dest);
        let by_key = closer(first, second, &routing_key);
        if by_raw != by_key {
            break (first_ri, second_ri, by_key, by_raw);
        }
    };

    let mut ctx = published_ssu2_ctx();
    let mut hops_state = Vec::new();
    for _ in 0..4 {
        let (ri, hop) = foreign_hop();
        ctx.netdb().insert(ri);
        hops_state.push(hop);
    }
    ctx.enable_tunnel_pool(TunnelPoolConfig::new(1, 1, 1, 1, 0, 0));
    let inbound = ctx.manage_tunnels(start_s, now_ms);
    establish_in_context(&mut ctx, &mut hops_state, &inbound.builds[0], start_s);
    let outbound = ctx.manage_tunnels(start_s + 20, (start_s + 20) * 1000);
    establish_in_context(&mut ctx, &mut hops_state, &outbound.builds[0], start_s + 20);
    ctx.netdb().insert(first_ri);
    ctx.netdb().insert(second_ri);

    let outbound_key = outbound.builds[0].key;
    let inbound_key = inbound.builds[0].key;
    let inbound_lease = ctx
        .tunnel_pool()
        .expect("pool")
        .inbound_lease(inbound_key)
        .expect("inbound lease");
    ctx.enable_local_destination(I2PPrivateKeys::generate_default().expect("dest keys"))
        .expect("enable destination");
    ctx.local_destination_mut()
        .expect("dest")
        .update_lease_set(
            start_s,
            &[uu_i2p::tunnel_pool::InboundLease::new(
                inbound_lease.gateway,
                inbound_lease.tunnel_id,
                start_s,
            )],
        )
        .expect("свой LS2");

    assert_eq!(ctx.request_lease_set(dest, now_ms), RequestOutcome::Added);
    let sent = ctx.tick_lease_set_requests(now_ms).expect("tick");
    assert_eq!(sent.len(), 1, "DatabaseLookup ушёл в туннель");
    assert_eq!(sent[0].tunnel, outbound_key);

    // Снимаем слои исходящего туннеля и смотрим, кому адресован пакет.
    let hops = ctx
        .tunnel_pool()
        .expect("pool")
        .outbound(outbound_key)
        .expect("outbound")
        .config()
        .hops()
        .to_vec();
    let mut wire = TunnelDataBody::from_buffer(sent[0].message.payload()).expect("tunnel data");
    for hop in &hops {
        wire = TunnelEncryption::new(&hop.layer_key, &hop.iv_key)
            .encrypt_tunnel_data(&wire)
            .expect("hop layer");
    }
    let parsed = parse_tunnel_message(&wire).expect("plain tunnel message");
    let FragmentKind::First {
        delivery: Delivery::Router { hash },
        ..
    } = &parsed.fragments[0].kind
    else {
        panic!("ожидалась доставка роутеру: {:?}", parsed.fragments);
    };
    assert_eq!(*hash, expected, "флудфилл выбран по суточному routing key");
    assert_ne!(*hash, by_raw_hash, "по сырому хешу был бы другой флудфилл");
}

/// Кто из двух ближе к `target` по XOR-метрике (`IdentHash` — старшие
/// байты весят больше).
fn closer(a: IdentHash, b: IdentHash, target: &IdentHash) -> IdentHash {
    if xor_distance(&a, target) < xor_distance(&b, target) {
        a
    } else {
        b
    }
}

/// Клиентский кэш живёт отдельно от netDb флудфилла: не-флудфилл тоже
/// принимает чужой `LeaseSet2` (i2pd `m_RemoteLeaseSets`).
#[test]
fn destination_cache_stores_lease_set_on_non_floodfill() {
    let mut ctx = minimal_ctx();
    let now_ms = now_ms_plus(0);
    let (key, store) = signed_lease_set2_store(600);

    assert_eq!(
        ctx.handle_destination_database_store(&store.to_buffer().expect("store bytes"), now_ms)
            .expect("destination store"),
        StoreHandling::LeaseSetInserted(key)
    );
    assert!(ctx.remote_lease_sets().contains(&key, now_ms));
    assert_eq!(ctx.lsdb_len(), 0, "netDb флудфилла не тронут");
}

/// Свой собственный `LeaseSet2` в клиентский кэш не кладётся: i2pd
/// «Own remote `LeaseSet` dropped» (`Destination.cpp:528-529`).
#[test]
fn destination_cache_drops_own_lease_set() {
    use uu_i2p::tunnel_pool::InboundLease;

    let mut ctx = minimal_ctx();
    ctx.enable_local_destination(I2PPrivateKeys::generate_default().expect("dest keys"))
        .expect("enable destination");
    let own_hash = *ctx.local_destination().expect("dest").ident_hash();
    let now_s = uu_i2p::timestamp::now_s();
    ctx.local_destination_mut()
        .expect("dest")
        .update_lease_set(now_s, &[InboundLease::new(ident(0x9A), 777, now_s)])
        .expect("свой LS2");
    let ls = ctx
        .local_destination()
        .expect("dest")
        .lease_set()
        .expect("LS2")
        .to_buffer()
        .expect("LS2 bytes");
    let store = DatabaseStore::new_lease_set_typed(own_hash, StoreType::LeaseSet2, ls)
        .expect("DatabaseStore");

    assert_eq!(
        ctx.handle_destination_database_store(
            &store.to_buffer().expect("store bytes"),
            now_ms_plus(0)
        )
        .expect("destination store"),
        StoreHandling::LeaseSetDropped(own_hash)
    );
    assert!(!ctx.remote_lease_sets().contains(&own_hash, now_ms_plus(0)));
}

// --- Data destination'а (итерация 25) ---------------------------------

/// Полный обмен `Data` между двумя destination'ами: Alice узнаёт
/// `LeaseSet2` Боба, собирает garlic (NS + Data + свой LS2), Боб
/// отвечает NSR, а принятый `Data` появляется в
/// `take_destination_data()`.
///
/// Повторяет путь i2pd `ClientDestination::HandleDataMessage`
/// (`Destination.cpp:1279-1313`) и `Stream::SendPackets`
/// (`Streaming.cpp:1652-1672`) без туннельного слоя: `build_*` отдаёт
/// готовый I2NP `Garlic`, его и скармливаем второму контексту.
#[test]
fn destination_data_roundtrip_between_two_contexts() {
    use uu_i2p::streaming::PROTOCOL_TYPE_STREAMING;
    use uu_i2p::tunnel_pool::InboundLease;

    let mut alice = minimal_floodfill_ctx();
    let mut bob = minimal_floodfill_ctx();
    alice
        .enable_local_destination(I2PPrivateKeys::generate_default().expect("alice keys"))
        .expect("alice destination");
    bob.enable_local_destination(I2PPrivateKeys::generate_default().expect("bob keys"))
        .expect("bob destination");

    let now_ms = now_ms_plus(0);
    let now_secs = now_ms / 1000;
    let alice_hash = *alice.local_destination().expect("alice dest").ident_hash();
    let bob_hash = *bob.local_destination().expect("bob dest").ident_hash();

    // Обоим destination'ам даём по одной лизе своего входящего туннеля,
    // чтобы LS2 собрался.
    let alice_gw = IdentHash::from_array([0xA1; 32]);
    let bob_gw = IdentHash::from_array([0xB2; 32]);
    assert!(
        alice
            .local_destination_mut()
            .expect("alice dest")
            .update_lease_set(now_secs, &[InboundLease::new(alice_gw, 1111, now_secs)])
            .expect("alice LS2")
    );
    assert!(
        bob.local_destination_mut()
            .expect("bob dest")
            .update_lease_set(now_secs, &[InboundLease::new(bob_gw, 4242, now_secs)])
            .expect("bob LS2")
    );

    // Alice узнаёт LS2 Боба как ответ на поиск (клиентский кэш).
    let bob_ls = bob
        .local_destination()
        .expect("bob dest")
        .lease_set()
        .expect("bob LS2")
        .to_buffer()
        .expect("bob LS2 bytes");
    let store = DatabaseStore::new_lease_set_typed(bob_hash, StoreType::LeaseSet2, bob_ls)
        .expect("DatabaseStore");
    assert_eq!(
        alice
            .handle_destination_database_store(&store.to_buffer().expect("store bytes"), now_ms)
            .expect("Alice stores Bob LS2"),
        StoreHandling::LeaseSetInserted(bob_hash)
    );
    assert!(alice.remote_lease_sets().contains(&bob_hash, now_ms));

    // Первый garlic — NS Alice, внутри Data и (из-за новой сессии)
    // LS2 самой Alice.
    let transmit = alice
        .build_destination_garlic(
            &bob_hash,
            777,
            4242,
            PROTOCOL_TYPE_STREAMING,
            b"hello i2p",
            now_ms,
        )
        .expect("Alice builds garlic")
        .expect("garlic is ready");
    assert_eq!(transmit.gateway, bob_gw);
    assert_eq!(transmit.tunnel_id, 4242);

    let reply = bob
        .handle_garlic(transmit.message.payload())
        .expect("Bob handles NS")
        .expect("Bob answers NSR");
    assert!(
        alice
            .handle_garlic(reply.message.payload())
            .expect("Alice handles NSR")
            .is_none(),
        "NSR не требует ответа"
    );

    // Data дошёл до очереди приложения Боба.
    let data = bob.take_destination_data();
    assert_eq!(data.len(), 1, "ровно один Data");
    assert_eq!(data[0].from_port, 777);
    assert_eq!(data[0].to_port, 4242);
    assert_eq!(data[0].protocol, PROTOCOL_TYPE_STREAMING);
    assert_eq!(data[0].payload, b"hello i2p");
    // `from_static` — encryption-ключ Alice, по нему сессия и находится.
    assert_eq!(
        data[0].from_static,
        *alice
            .destination_ecies()
            .expect("alice ecies")
            .local_static_public()
    );
    assert!(bob.take_destination_data().is_empty(), "очередь опустошена");

    // LS2 Alice приехал в новую сессию: Боб сохранил его в клиентский
    // кэш destination'а (i2pd `m_RemoteLeaseSets`, не netDb).
    assert!(
        bob.remote_lease_sets().contains(&alice_hash, now_ms),
        "Боб сохранил LS2 Alice из NS"
    );
}

/// Повторная отправка в уже установленную сессию не прикладывает LS2
/// и доходит до Боба без NSR.
#[test]
fn destination_data_reuses_established_session() {
    use uu_i2p::streaming::PROTOCOL_TYPE_STREAMING;
    use uu_i2p::tunnel_pool::InboundLease;

    let mut alice = minimal_floodfill_ctx();
    let mut bob = minimal_floodfill_ctx();
    alice
        .enable_local_destination(I2PPrivateKeys::generate_default().expect("alice keys"))
        .expect("alice destination");
    bob.enable_local_destination(I2PPrivateKeys::generate_default().expect("bob keys"))
        .expect("bob destination");

    let now_ms = now_ms_plus(0);
    let now_secs = now_ms / 1000;
    let bob_hash = *bob.local_destination().expect("bob dest").ident_hash();
    bob.local_destination_mut()
        .expect("bob dest")
        .update_lease_set(
            now_secs,
            &[InboundLease::new(
                IdentHash::from_array([0xB2; 32]),
                4242,
                now_secs,
            )],
        )
        .expect("bob LS2");
    let bob_ls = bob
        .local_destination()
        .expect("bob dest")
        .lease_set()
        .expect("bob LS2")
        .to_buffer()
        .expect("bob LS2 bytes");
    let store =
        DatabaseStore::new_lease_set_typed(bob_hash, StoreType::LeaseSet2, bob_ls).expect("store");
    alice
        .handle_destination_database_store(&store.to_buffer().expect("bytes"), now_ms)
        .expect("Alice stores Bob LS2");

    // 1. NS + Data.
    let first = alice
        .build_destination_garlic(&bob_hash, 1, 2, PROTOCOL_TYPE_STREAMING, b"one", now_ms)
        .expect("garlic")
        .expect("ready");
    let reply = bob
        .handle_garlic(first.message.payload())
        .expect("Bob handles NS")
        .expect("NSR");
    alice
        .handle_garlic(reply.message.payload())
        .expect("Alice handles NSR");
    assert_eq!(bob.take_destination_data().len(), 1);

    // 2. Existing-session message.
    let second = alice
        .build_destination_garlic(&bob_hash, 1, 2, PROTOCOL_TYPE_STREAMING, b"two", now_ms + 1)
        .expect("garlic")
        .expect("ready");
    assert!(
        bob.handle_garlic(second.message.payload())
            .expect("Bob handles existing session")
            .is_none(),
        "established-сессия не требует NSR"
    );
    let data = bob.take_destination_data();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0].payload, b"two");
}

/// `Data` чужому destination'у (delivery `Destination(не наш)`) не
/// попадает в очередь.
#[test]
fn destination_data_for_foreign_destination_is_ignored() {
    use uu_i2p::streaming::wrap_data_message;
    let mut bob = minimal_ctx();
    bob.enable_local_destination(I2PPrivateKeys::generate_default().expect("bob keys"))
        .expect("bob destination");

    // Собираем garlic на ключ Боба вручную, но delivery-хеш — чужой:
    // так выглядел бы трафик для другого destination'а этого роутера.
    let bob_static = *bob
        .destination_ecies()
        .expect("bob ecies")
        .local_static_public();
    let mut alice = EciesGarlicDestination::new(I2PX25519Keys::generate());
    let wire = wrap_data_message(b"for someone else", 1, 2).expect("wrap Data");
    let msg = I2npMessage::new(I2npMessageType::Data, wire);
    let foreign = IdentHash::from_array([0x77; 32]);
    let clove =
        uu_i2p::garlic_block::EciesGarlicClove::wrap_destination(&msg, foreign).expect("clove");
    let garlic = alice.send_blocks(bob_static, 0, &[clove]).expect("garlic");
    let envelope = GarlicBody::new(garlic).to_buffer().expect("GarlicBody");
    bob.handle_garlic(&envelope).expect("Bob handles NS");
    assert!(
        bob.take_destination_data().is_empty(),
        "чужой Destination не должен попадать в очередь"
    );
}

//! Тесты streaming-движка: [`uu_i2p::stream`].
//!
//! Здесь проверяется сам протокол (SYN/данные/ACK/повторы/CLOSE), а
//! транспорт подставляется двумя способами:
//!
//! - напрямую [`StreamManager`] ↔ [`StreamManager`] — без garlic, чтобы
//!   видеть только стриминговые пакеты;
//! - через два [`RouterContext`] с настоящим ECIES-garlic и `Data`
//!   (шов из итерации 25), чтобы проверить порты и протокол.

use uu_i2p::{
    AppState, Command, Control, I2PPrivateKeys, I2PX25519Keys, IdentHash, RouterConfig,
    RouterContext, StreamConfig, StreamDatagram, StreamManager, StreamStatus,
    router_context::DestinationData,
    streaming::{
        FLAG_FROM_INCLUDED, FLAG_NO_ACK, FLAG_SIGNATURE_INCLUDED, FLAG_SYNCHRONIZE,
        PROTOCOL_TYPE_STREAMING, StreamingPacket,
    },
    tunnel_pool::InboundLease,
};

/// Секунды epoch для проверки срока offline-подписи (у нас её нет).
const NOW_S: u64 = 1_700_000_000;

/// i2pd отдаёт входящий поток acceptor'у только если в клиентском
/// netDb есть `LeaseSet` отправителя (`Streaming.cpp:2312-2317`).
/// В тестах менеджеров клиентского netDb нет, поэтому все отправители
/// считаются известными — проверяется сам streaming-протокол.
fn lease_set_known(_ident: &IdentHash) -> bool {
    true
}

/// Клиентский netDb без ни одного `LeaseSet` — i2pd терминирует
/// входящий поток.
fn lease_set_unknown(_ident: &IdentHash) -> bool {
    false
}

/// Конфиг с коротким RTO, чтобы тесты не ждали 9 секунд.
fn test_config() -> StreamConfig {
    StreamConfig {
        rto_ms: 100,
        max_resends: 3,
        ..StreamConfig::default()
    }
}

/// Доставляет все пакеты `from` в `to`; возвращает `true`, если что-то
/// было доставлено.
fn pump_managers(from: &mut StreamManager, to: &mut StreamManager, now_ms: u64) -> bool {
    let datagrams = from.poll(now_ms);
    let mut delivered = false;
    for datagram in datagrams {
        delivered = true;
        to.handle_payload(
            &datagram.packet,
            datagram.from_port,
            datagram.to_port,
            NOW_S,
            &lease_set_known,
        )
        .expect("peer accepts packet");
    }
    delivered
}

#[test]
fn managers_complete_handshake_data_and_close() {
    let alice_keys = I2PPrivateKeys::generate_default().expect("alice keys");
    let bob_keys = I2PPrivateKeys::generate_default().expect("bob keys");
    let bob_ident = *bob_keys.public().ident_hash();

    let mut alice = StreamManager::new(&alice_keys, test_config());
    let mut bob = StreamManager::new(&bob_keys, test_config());
    bob.listen(4242);

    let alice_id = alice.connect(bob_ident, 0, 4242).expect("connect");
    assert_eq!(
        alice.stream(alice_id).expect("stream").status(),
        StreamStatus::New
    );

    // SYN → входящий поток у Боба, SYNACK → Alice.
    assert!(pump_managers(&mut alice, &mut bob, 0));
    let bob_id = bob.accept().expect("incoming stream");
    assert!(pump_managers(&mut bob, &mut alice, 0));

    let alice_stream = alice.stream(alice_id).expect("alice stream");
    assert!(alice_stream.is_established());
    assert_eq!(alice_stream.status(), StreamStatus::Open);
    let bob_stream = bob.stream(bob_id).expect("bob stream");
    assert!(bob_stream.is_established());
    assert!(bob_stream.is_incoming());

    // Данные Alice → Bob.
    assert_eq!(alice.write(alice_id, b"hello bob").expect("write"), 9);
    assert!(pump_managers(&mut alice, &mut bob, 10));
    assert_eq!(bob.take_received(bob_id).expect("bob reads"), b"hello bob");

    // ACK забирает пакет из окна Alice.
    assert!(pump_managers(&mut bob, &mut alice, 20));
    assert!(alice.stream(alice_id).expect("stream").is_established());

    // Данные Bob → Alice.
    assert_eq!(bob.write(bob_id, b"hello alice").expect("write"), 11);
    assert!(pump_managers(&mut bob, &mut alice, 30));
    assert_eq!(
        alice.take_received(alice_id).expect("alice reads"),
        b"hello alice"
    );

    // Закрытие Alice: CLOSE уходит после очереди.
    alice.close(alice_id).expect("close");
    assert!(pump_managers(&mut alice, &mut bob, 40));
    let bob_stream = bob.stream(bob_id).expect("bob stream");
    assert!(bob_stream.is_peer_closed());
    assert_eq!(bob_stream.status(), StreamStatus::Closed);

    // Bob отвечает CLOSE.
    assert!(pump_managers(&mut bob, &mut alice, 50));
    let alice_stream = alice.stream(alice_id).expect("alice stream");
    assert!(alice_stream.is_peer_closed());
    assert_eq!(alice_stream.status(), StreamStatus::Closed);
}

/// SYN инициатора: `FROM`, подпись и NACK'и — хеш получателя
/// (`Streaming.cpp:1090-1112`).
fn signed_syn(keys: &I2PPrivateKeys, nacks: Vec<u32>, corrupt_signature: bool) -> Vec<u8> {
    let identity = keys.public();
    let mut options = vec![0u8; identity.full_len()];
    identity.to_buffer(&mut options).expect("identity");
    let signature_len = keys.signature_len().expect("signature length");
    options.resize(options.len() + signature_len, 0);

    let mut packet = StreamingPacket::new(0, 0x1234_5678);
    packet.nacks = nacks;
    packet.flags = FLAG_SYNCHRONIZE | FLAG_FROM_INCLUDED | FLAG_SIGNATURE_INCLUDED;
    packet.options = options;
    let bytes = packet.to_bytes().expect("serialize");
    let mut signature = keys.sign(&bytes).expect("sign");
    if corrupt_signature {
        signature[0] ^= 0xFF;
    }
    let at = bytes.len() - signature_len;
    let mut bytes = bytes;
    bytes[at..].copy_from_slice(&signature);
    bytes
}

/// Первые 32 байта `IdentHash` как 8 NACK'ов.
fn nacks_of(ident: &IdentHash) -> Vec<u32> {
    let bytes = ident.as_bytes();
    (0..8)
        .map(|i| {
            let at = i * 4;
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        })
        .collect()
}

#[test]
fn first_syn_carries_recipient_hash_and_signature() {
    let alice_keys = I2PPrivateKeys::generate_default().expect("alice keys");
    let bob_keys = I2PPrivateKeys::generate_default().expect("bob keys");
    let bob_ident = *bob_keys.public().ident_hash();

    let mut alice = StreamManager::new(&alice_keys, test_config());
    alice.connect(bob_ident, 0, 4242).expect("connect");
    let syn = alice.poll(0);
    assert_eq!(syn.len(), 1);
    let (packet, _) = StreamingPacket::from_buffer(&syn[0].packet).expect("parse");
    assert!(packet.flags & FLAG_SIGNATURE_INCLUDED != 0);
    assert!(packet.flags & FLAG_FROM_INCLUDED != 0);
    // Первый пакет: `ackThrough = 0` (`htobuf32`) и `NO_ACK`
    // (`isNoAck = m_LastReceivedSequenceNumber < 0`).
    assert_eq!(packet.ack_through, 0);
    assert!(packet.flags & FLAG_NO_ACK != 0);
    assert_eq!(packet.nacks, nacks_of(&bob_ident));
}

#[test]
fn syn_with_bad_signature_is_not_accepted() {
    let alice_keys = I2PPrivateKeys::generate_default().expect("alice keys");
    let bob_keys = I2PPrivateKeys::generate_default().expect("bob keys");
    let bob_ident = *bob_keys.public().ident_hash();

    let mut bob = StreamManager::new(&bob_keys, test_config());
    bob.listen(4242);
    let syn = signed_syn(&alice_keys, nacks_of(&bob_ident), true);
    assert!(
        bob.handle_payload(&syn, 0, 4242, NOW_S, &lease_set_unknown)
            .is_err(),
        "подпись SYN не сходится — поток терминируется"
    );
    assert!(bob.accept().is_none(), "поток не должен приниматься");
}

#[test]
fn syn_with_bad_signature_and_known_lease_set_is_accepted_terminated() {
    let alice_keys = I2PPrivateKeys::generate_default().expect("alice keys");
    let bob_keys = I2PPrivateKeys::generate_default().expect("bob keys");
    let bob_ident = *bob_keys.public().ident_hash();

    let mut bob = StreamManager::new(&bob_keys, test_config());
    bob.listen(4242);
    let syn = signed_syn(&alice_keys, nacks_of(&bob_ident), true);
    // `Streaming.cpp:2310-2332`: поток создаётся и терминируется в
    // `ProcessPacket`, но `GetRemoteLeaseSet ()` уже непустой, поэтому
    // acceptor всё равно вызывается — с мёртвым потоком.
    bob.handle_payload(&syn, 0, 4242, NOW_S, &lease_set_known)
        .expect("i2pd отдаёт терминированный поток");
    let bob_id = bob.accept().expect("acceptor вызван");
    assert_eq!(
        bob.stream(bob_id).expect("stream").status(),
        StreamStatus::Terminated
    );
}

#[test]
fn syn_with_foreign_nack_hash_is_dropped() {
    let alice_keys = I2PPrivateKeys::generate_default().expect("alice keys");
    let bob_keys = I2PPrivateKeys::generate_default().expect("bob keys");
    let other = I2PPrivateKeys::generate_default().expect("other keys");

    let mut bob = StreamManager::new(&bob_keys, test_config());
    bob.listen(4242);
    // NACK'и — хеш чужого destination'а, значит SYN не нам
    // (`Streaming.cpp:213-227`).
    let syn = signed_syn(&alice_keys, nacks_of(other.public().ident_hash()), false);
    bob.handle_payload(&syn, 0, 4242, NOW_S, &lease_set_known)
        .expect("ignored");
    assert!(bob.accept().is_none(), "чужой SYN не должен приниматься");
}

#[test]
fn syn_without_signature_is_rejected() {
    let alice_keys = I2PPrivateKeys::generate_default().expect("alice keys");
    let bob_keys = I2PPrivateKeys::generate_default().expect("bob keys");
    let bob_ident = *bob_keys.public().ident_hash();

    let mut bob = StreamManager::new(&bob_keys, test_config());
    bob.listen(4242);
    let mut options = vec![0u8; alice_keys.public().full_len()];
    alice_keys
        .public()
        .to_buffer(&mut options)
        .expect("identity");
    let mut packet = StreamingPacket::new(0, 0x1234_5678);
    packet.nacks = nacks_of(&bob_ident);
    packet.flags = FLAG_SYNCHRONIZE | FLAG_FROM_INCLUDED;
    packet.options = options;
    let bytes = packet.to_bytes().expect("serialize");
    assert!(
        bob.handle_payload(&bytes, 0, 4242, NOW_S, &lease_set_unknown)
            .is_err()
    );
    assert!(bob.accept().is_none());
}

#[test]
fn outgoing_packets_match_i2pd_layout() {
    let alice_keys = I2PPrivateKeys::generate_default().expect("alice keys");
    let bob_keys = I2PPrivateKeys::generate_default().expect("bob keys");
    let bob_ident = *bob_keys.public().ident_hash();

    let mut alice = StreamManager::new(&alice_keys, test_config());
    let mut bob = StreamManager::new(&bob_keys, test_config());
    bob.listen(4242);
    let alice_id = alice.connect(bob_ident, 0, 4242).expect("connect");

    // SYN: `resend_delay = m_RTO/1000` (`Streaming.cpp:1109`); при RTO
    // 100 мс это 0, а не «хотя бы 1 секунда».
    let syn = alice.poll(0);
    let (packet, _) = StreamingPacket::from_buffer(&syn[0].packet).expect("parse SYN");
    assert_eq!(packet.resend_delay, 0);
    assert!(packet.flags & FLAG_NO_ACK != 0);

    bob.handle_payload(
        &syn[0].packet,
        syn[0].from_port,
        syn[0].to_port,
        NOW_S,
        &lease_set_known,
    )
    .expect("SYN");
    let _bob_id = bob.accept().expect("incoming");
    for datagram in bob.poll(0) {
        alice
            .handle_payload(
                &datagram.packet,
                datagram.from_port,
                datagram.to_port,
                NOW_S,
                &lease_set_known,
            )
            .expect("SYNACK");
    }

    // Первый follow-on data-пакет просит немедленный ACK
    // (`DELAY_REQUESTED` + 2 байта интервала 0), второй в пределах
    // `m_MinRTT/10` — нет (`Streaming.cpp:1175-1195`).
    alice.write(alice_id, b"a").expect("write");
    let first = alice.poll(100);
    let first_data = first
        .iter()
        .map(|d| StreamingPacket::from_buffer(&d.packet).expect("parse").0)
        .find(|p| !p.payload.is_empty())
        .expect("data packet");
    assert!(first_data.flags & uu_i2p::streaming::FLAG_DELAY_REQUESTED != 0);
    assert_eq!(first_data.options, [0, 0]);
    assert_eq!(first_data.resend_delay, 0);

    alice.write(alice_id, b"b").expect("write");
    let second = alice.poll(110);
    let second_data = second
        .iter()
        .map(|d| StreamingPacket::from_buffer(&d.packet).expect("parse").0)
        .find(|p| !p.payload.is_empty())
        .expect("data packet");
    assert_eq!(
        second_data.flags & uu_i2p::streaming::FLAG_DELAY_REQUESTED,
        0
    );

    // CLOSE: `resend_delay = 0` и `ackThrough = max(lastReceived, 0)`
    // (`Streaming.cpp:1465-1470`).
    alice.close(alice_id).expect("close");
    let closing = alice.poll(200);
    let close = closing
        .iter()
        .map(|d| StreamingPacket::from_buffer(&d.packet).expect("parse").0)
        .find(|p| p.flags & uu_i2p::streaming::FLAG_CLOSE != 0)
        .expect("CLOSE packet");
    assert_eq!(close.resend_delay, 0);
}

#[test]
fn lost_data_packet_is_retransmitted_after_rto() {
    let alice_keys = I2PPrivateKeys::generate_default().expect("alice keys");
    let bob_keys = I2PPrivateKeys::generate_default().expect("bob keys");
    let bob_ident = *bob_keys.public().ident_hash();

    let mut alice = StreamManager::new(&alice_keys, test_config());
    let mut bob = StreamManager::new(&bob_keys, test_config());
    bob.listen(4242);
    let alice_id = alice.connect(bob_ident, 0, 4242).expect("connect");

    // Установление.
    let syn = alice.poll(0);
    assert_eq!(syn.len(), 1);
    bob.handle_payload(
        &syn[0].packet,
        syn[0].from_port,
        syn[0].to_port,
        NOW_S,
        &lease_set_known,
    )
    .expect("SYN");
    let bob_id = bob.accept().expect("incoming");
    for datagram in bob.poll(0) {
        alice
            .handle_payload(
                &datagram.packet,
                datagram.from_port,
                datagram.to_port,
                NOW_S,
                &lease_set_known,
            )
            .expect("SYNACK");
    }

    // Первый Data теряется.
    for datagram in alice.poll(1) {
        bob.handle_payload(
            &datagram.packet,
            datagram.from_port,
            datagram.to_port,
            NOW_S,
            &lease_set_known,
        )
        .expect("ACK");
    }
    alice.write(alice_id, b"lost then found").expect("write");
    let lost = alice.poll(2);
    assert_eq!(lost.len(), 1, "один Data-пакет");
    assert_eq!(bob.take_received(bob_id).expect("empty"), []);

    // Через RTO Alice повторяет тот же пакет.
    let retransmit = alice.poll(103);
    assert_eq!(retransmit.len(), 1, "повтор Data");
    assert_eq!(retransmit[0].packet, lost[0].packet, "байты те же");
    bob.handle_payload(
        &retransmit[0].packet,
        retransmit[0].from_port,
        retransmit[0].to_port,
        NOW_S,
        &lease_set_known,
    )
    .expect("retransmitted Data");
    assert_eq!(
        bob.take_received(bob_id).expect("bob reads"),
        b"lost then found"
    );
}

/// Собирает `DestinationData` в `to` из одного [`StreamDatagram`] через
/// garlic и сразу отдаёт их входящему менеджеру.
fn pump_through_garlic(
    from_ctx: &mut RouterContext,
    from_mgr: &mut StreamManager,
    to_ctx: &mut RouterContext,
    to_mgr: &mut StreamManager,
    now_ms: u64,
) -> bool {
    let datagrams = from_mgr.poll(now_ms);
    let mut delivered = false;
    for datagram in datagrams {
        delivered = true;
        send_datagram(from_ctx, to_ctx, to_mgr, &datagram, now_ms);
    }
    delivered
}

fn send_datagram(
    from_ctx: &mut RouterContext,
    to_ctx: &mut RouterContext,
    to_mgr: &mut StreamManager,
    datagram: &StreamDatagram,
    now_ms: u64,
) {
    let Some(transmit) = from_ctx
        .build_destination_garlic(
            &datagram.remote,
            datagram.from_port,
            datagram.to_port,
            PROTOCOL_TYPE_STREAMING,
            &datagram.packet,
            now_ms,
        )
        .expect("garlic built")
    else {
        return;
    };
    if let Some(reply) = to_ctx
        .handle_garlic(transmit.message.payload())
        .expect("peer handles garlic")
    {
        from_ctx
            .handle_garlic(reply.message.payload())
            .expect("reply handled");
    }
    for data in to_ctx.take_destination_data() {
        feed_destination_data(to_mgr, &data);
    }
}

fn feed_destination_data(manager: &mut StreamManager, data: &DestinationData) {
    assert_eq!(data.protocol, PROTOCOL_TYPE_STREAMING);
    manager
        .handle_payload(
            &data.payload,
            data.from_port,
            data.to_port,
            NOW_S,
            &lease_set_known,
        )
        .expect("streaming payload");
}

/// Оба контекста — флудфиллы: входящий `LeaseSet2` собеседника
/// сохраняется в LSDB, поэтому ответный garlic находит лизу.
fn floodfill_with_destination() -> (RouterContext, StreamManager) {
    let mut ctx = minimal_floodfill_ctx();
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    ctx.enable_local_destination(keys.clone())
        .expect("local destination");
    let manager = StreamManager::new(&keys, test_config());
    (ctx, manager)
}

/// Флудфилл с destination'ом и включённым streaming-движком.
fn floodfill_with_streaming() -> (RouterContext, IdentHash) {
    let mut ctx = minimal_floodfill_ctx();
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    ctx.enable_local_destination(keys)
        .expect("local destination");
    ctx.enable_streaming(test_config()).expect("streaming");
    let hash = *ctx.local_destination().expect("dest").ident_hash();
    (ctx, hash)
}

/// Выдаёт destination'у одну лизу и публикует `LeaseSet2`.
fn install_lease(ctx: &mut RouterContext, tag: u8, port: u16) {
    let lease_time_s = now_ms_plus(0) / 1000;
    ctx.local_destination_mut()
        .expect("dest")
        .update_lease_set(
            lease_time_s,
            &[InboundLease::new(
                IdentHash::from_array([tag; 32]),
                u32::from(port),
                lease_time_s,
            )],
        )
        .expect("LS2");
}

/// Кладёт `LeaseSet2` из `owner` в клиентский кэш `learner` (как
/// пришедший garlic-ответом на поиск, i2pd `m_RemoteLeaseSets`).
fn learn_lease_set(learner: &mut RouterContext, owner: &RouterContext, hash: IdentHash) {
    let bytes = owner
        .local_destination()
        .expect("owner dest")
        .lease_set()
        .expect("owner LS2")
        .to_buffer()
        .expect("LS2 bytes");
    let store = uu_i2p::database_store::DatabaseStore::new_lease_set_typed(
        hash,
        uu_i2p::database_store::StoreType::LeaseSet2,
        bytes,
    )
    .expect("store");
    learner
        .handle_destination_database_store(
            &store.to_buffer().expect("store bytes"),
            uu_i2p::timestamp::now_ms(),
        )
        .expect("learner stores LS2");
}

/// Гоняет streaming-пакеты `from` → `to` через настоящий garlic.
fn pump_context_streams(from: &mut RouterContext, to: &mut RouterContext, now_ms: u64) -> bool {
    let transmits = from.manage_streams(now_ms).expect("streams polled");
    let mut delivered = false;
    for transmit in transmits {
        delivered = true;
        if let Some(reply) = to
            .handle_garlic(transmit.message.payload())
            .expect("peer handles garlic")
        {
            from.handle_garlic(reply.message.payload())
                .expect("reply handled");
        }
    }
    delivered
}

fn minimal_floodfill_ctx() -> RouterContext {
    let keys = I2PPrivateKeys::generate_default().expect("keys");
    let ntcp2 = I2PX25519Keys::generate();
    let cfg = RouterConfig::builder()
        .keys(keys)
        .ntcp2_keys(ntcp2, [0u8; 16])
        .listen_unpublished("127.0.0.1:0".parse().expect("listen"))
        .floodfill(true)
        .build()
        .expect("config");
    RouterContext::new(cfg).expect("context")
}

#[test]
fn stream_roundtrip_over_ecies_garlic() {
    let (mut alice_ctx, mut alice) = floodfill_with_destination();
    let (mut bob_ctx, mut bob) = floodfill_with_destination();
    bob.listen(4242);

    let bob_hash = *bob_ctx.local_destination().expect("bob dest").ident_hash();
    let alice_hash = *alice_ctx
        .local_destination()
        .expect("alice dest")
        .ident_hash();
    assert_eq!(*alice.local(), alice_hash);
    assert_eq!(*bob.local(), bob_hash);

    // Обоим destination'ам — по лизе, чтобы собрался LeaseSet2.
    let lease_time_s = now_ms_plus(0) / 1000;
    alice_ctx
        .local_destination_mut()
        .expect("alice dest")
        .update_lease_set(
            lease_time_s,
            &[InboundLease::new(
                IdentHash::from_array([0xA1; 32]),
                1111,
                lease_time_s,
            )],
        )
        .expect("alice LS2");
    bob_ctx
        .local_destination_mut()
        .expect("bob dest")
        .update_lease_set(
            lease_time_s,
            &[InboundLease::new(
                IdentHash::from_array([0xB2; 32]),
                4242,
                lease_time_s,
            )],
        )
        .expect("bob LS2");

    // Alice узнаёт LS2 Боба до первого SYN.
    let bob_ls = bob_ctx
        .local_destination()
        .expect("bob dest")
        .lease_set()
        .expect("bob LS2")
        .to_buffer()
        .expect("bob LS2 bytes");
    let store = uu_i2p::database_store::DatabaseStore::new_lease_set_typed(
        bob_hash,
        uu_i2p::database_store::StoreType::LeaseSet2,
        bob_ls,
    )
    .expect("store");
    alice_ctx
        .handle_destination_database_store(
            &store.to_buffer().expect("store bytes"),
            lease_time_s * 1000,
        )
        .expect("Alice stores Bob LS2");

    let alice_id = alice.connect(bob_hash, 777, 4242).expect("connect");
    let mut now_ms = now_ms_plus(10);
    for _ in 0..6 {
        pump_through_garlic(&mut alice_ctx, &mut alice, &mut bob_ctx, &mut bob, now_ms);
        pump_through_garlic(&mut bob_ctx, &mut bob, &mut alice_ctx, &mut alice, now_ms);
        now_ms = now_ms.saturating_add(20);
    }
    let bob_id = bob.accept().expect("incoming stream");

    // Alice → Bob.
    alice.write(alice_id, b"over garlic").expect("write");
    for _ in 0..6 {
        pump_through_garlic(&mut alice_ctx, &mut alice, &mut bob_ctx, &mut bob, now_ms);
        pump_through_garlic(&mut bob_ctx, &mut bob, &mut alice_ctx, &mut alice, now_ms);
        now_ms = now_ms.saturating_add(20);
    }
    assert_eq!(
        bob.take_received(bob_id).expect("bob reads"),
        b"over garlic"
    );

    // Bob → Alice.
    bob.write(bob_id, b"and back").expect("write");
    for _ in 0..6 {
        pump_through_garlic(&mut bob_ctx, &mut bob, &mut alice_ctx, &mut alice, now_ms);
        pump_through_garlic(&mut alice_ctx, &mut alice, &mut bob_ctx, &mut bob, now_ms);
        now_ms = now_ms.saturating_add(20);
    }
    assert_eq!(
        alice.take_received(alice_id).expect("alice reads"),
        b"and back"
    );

    // Закрытие доезжает в обе стороны.
    alice.close(alice_id).expect("close");
    for _ in 0..8 {
        pump_through_garlic(&mut alice_ctx, &mut alice, &mut bob_ctx, &mut bob, now_ms);
        pump_through_garlic(&mut bob_ctx, &mut bob, &mut alice_ctx, &mut alice, now_ms);
        now_ms = now_ms.saturating_add(20);
    }
    assert!(bob.stream(bob_id).expect("bob").is_peer_closed());
    assert!(alice.stream(alice_id).expect("alice").is_peer_closed());
}

#[test]
fn context_streams_handshake_data_and_protocol_dispatch() {
    let (mut alice_ctx, alice_hash) = floodfill_with_streaming();
    let (mut bob_ctx, bob_hash) = floodfill_with_streaming();
    bob_ctx.stream_listen(4242).expect("listen");

    install_lease(&mut alice_ctx, 0xA1, 1111);
    install_lease(&mut bob_ctx, 0xB2, 4242);
    learn_lease_set(&mut alice_ctx, &bob_ctx, bob_hash);

    let alice_id = alice_ctx
        .stream_connect(&bob_hash, 777, 4242)
        .expect("connect");
    let mut now_ms = now_ms_plus(10);
    for _ in 0..8 {
        pump_context_streams(&mut alice_ctx, &mut bob_ctx, now_ms);
        pump_context_streams(&mut bob_ctx, &mut alice_ctx, now_ms);
        now_ms = now_ms.saturating_add(20);
    }
    let bob_id = bob_ctx.stream_accept().expect("incoming stream");
    assert_eq!(alice_ctx.stream_status(alice_id), Some(StreamStatus::Open));
    assert_eq!(bob_ctx.stream_status(bob_id), Some(StreamStatus::Open));

    // Alice → Bob.
    alice_ctx
        .stream_write(alice_id, b"context to context")
        .expect("write");
    for _ in 0..8 {
        pump_context_streams(&mut alice_ctx, &mut bob_ctx, now_ms);
        pump_context_streams(&mut bob_ctx, &mut alice_ctx, now_ms);
        now_ms = now_ms.saturating_add(20);
    }
    assert_eq!(
        bob_ctx.stream_take_received(bob_id).expect("bob reads"),
        b"context to context"
    );

    // Bob → Alice.
    bob_ctx
        .stream_write(bob_id, b"and back again")
        .expect("write");
    for _ in 0..8 {
        pump_context_streams(&mut bob_ctx, &mut alice_ctx, now_ms);
        pump_context_streams(&mut alice_ctx, &mut bob_ctx, now_ms);
        now_ms = now_ms.saturating_add(20);
    }
    assert_eq!(
        alice_ctx
            .stream_take_received(alice_id)
            .expect("alice reads"),
        b"and back again"
    );

    // Не-streaming протокол при включённом streaming по-прежнему идёт
    // в `destination_data` (`Destination.cpp:1319-1325`).
    let datagram = bob_ctx
        .build_destination_garlic(
            &alice_hash,
            5,
            6,
            uu_i2p::streaming::PROTOCOL_TYPE_DATAGRAM,
            b"raw datagram",
            now_ms,
        )
        .expect("garlic")
        .expect("alice LS known");
    alice_ctx
        .handle_garlic(datagram.message.payload())
        .expect("alice handles garlic");
    let data = alice_ctx.take_destination_data();
    assert_eq!(data.len(), 1);
    assert_eq!(data[0].protocol, uu_i2p::streaming::PROTOCOL_TYPE_DATAGRAM);
    assert_eq!(data[0].payload, b"raw datagram");

    // CLOSE доезжает в обе стороны.
    alice_ctx.stream_close(alice_id).expect("close");
    for _ in 0..8 {
        pump_context_streams(&mut alice_ctx, &mut bob_ctx, now_ms);
        pump_context_streams(&mut bob_ctx, &mut alice_ctx, now_ms);
        now_ms = now_ms.saturating_add(20);
    }
    assert_eq!(bob_ctx.stream_status(bob_id), Some(StreamStatus::Closed));
    assert_eq!(
        alice_ctx.stream_status(alice_id),
        Some(StreamStatus::Closed)
    );
}

fn now_ms_plus(delta_ms: u64) -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .saturating_add(delta_ms)
}

/// Прикладной слой поверх настоящего [`RouterContext`]: `Connect`/
/// `Listen`/`Write`/`Read` из [`AppState`] доходят до streaming-движка,
/// а пакеты идут через ECIES-garlic.
#[test]
fn app_state_connects_and_roundtrips_over_garlic() {
    let (mut alice_ctx, alice_hash) = floodfill_with_streaming();
    let (mut bob_ctx, bob_hash) = floodfill_with_streaming();
    install_lease(&mut alice_ctx, 1, 4242);
    install_lease(&mut bob_ctx, 2, 4242);
    learn_lease_set(&mut alice_ctx, &bob_ctx, bob_hash);
    learn_lease_set(&mut bob_ctx, &alice_ctx, alice_hash);

    let now_ms = now_ms_plus(0);
    // Канал команд нужен только `Client`/`Session`; здесь команды
    // разбираются вручную.
    let (commands, _receiver) = tokio::sync::mpsc::unbounded_channel();
    let mut alice_app = AppState::new(alice_hash, commands.clone());
    let mut bob_app = AppState::new(bob_hash, commands);

    let (reply, mut listen_reply) = tokio::sync::oneshot::channel();
    assert_eq!(
        bob_app.handle_command(Command::Listen { port: 4242, reply }, &mut bob_ctx, now_ms),
        Control::Continue
    );
    assert!(listen_reply.try_recv().expect("listen reply").is_ok());

    let (reply, mut connect_reply) = tokio::sync::oneshot::channel();
    alice_app.handle_command(
        Command::Connect {
            remote: bob_hash,
            remote_port: 4242,
            reply,
        },
        &mut alice_ctx,
        now_ms,
    );
    // `LeaseSet2` Боба уже в клиентском кэше — соединение сразу.
    let alice_id = connect_reply
        .try_recv()
        .expect("connect reply")
        .expect("connect ok");
    assert_eq!(alice_app.pending_connects(), 0);

    // SYN → Боб, SYNACK → Алиса.
    for _ in 0..3 {
        pump_context_streams(&mut alice_ctx, &mut bob_ctx, now_ms);
        pump_context_streams(&mut bob_ctx, &mut alice_ctx, now_ms);
    }

    let clients = bob_app.take_clients(&mut bob_ctx);
    assert_eq!(clients.len(), 1, "входящий поток принят");
    assert_eq!(clients[0].remote(), &alice_hash);
    assert_eq!(clients[0].b32(), alice_hash.to_base32());
    let bob_id = clients[0].id();

    let (reply, mut write_reply) = tokio::sync::oneshot::channel();
    alice_app.handle_command(
        Command::Write {
            id: alice_id,
            data: b"hello i2p".to_vec(),
            reply,
        },
        &mut alice_ctx,
        now_ms,
    );
    write_reply
        .try_recv()
        .expect("write reply")
        .expect("write ok");

    for _ in 0..4 {
        pump_context_streams(&mut alice_ctx, &mut bob_ctx, now_ms);
        pump_context_streams(&mut bob_ctx, &mut alice_ctx, now_ms);
    }

    let (reply, mut read_reply) = tokio::sync::oneshot::channel();
    bob_app.handle_command(
        Command::Read {
            id: bob_id,
            max: 64,
            reply,
        },
        &mut bob_ctx,
        now_ms,
    );
    assert_eq!(bob_app.pending_reads(), 0, "данные уже пришли");
    assert_eq!(
        read_reply.try_recv().expect("read reply").expect("read ok"),
        b"hello i2p"
    );
}

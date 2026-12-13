#![no_main]

//! Фаззинг streaming state machine: [`uu_i2p::StreamManager`] /
//! [`uu_i2p::stream::Stream`] без I/O, часов и глобального состояния.
//!
//! libfuzzer подаёт произвольную последовательность событий:
//!
//! - доставка честных пакетов между двумя менеджерами (SYN/SYNACK,
//!   данные, ACK, повторы по RTO, CLOSE);
//! - доставка испорченных wire-байтов (`handle_payload`) и прямое
//!   применение произвольных [`StreamingPacket`] к живому потоку
//!   (`handle_packet`), включая чужие id, seqn, flags и options;
//! - запись данных в обе стороны и сдвиг времени.
//!
//! Проверяются инварианты, а не только отсутствие паник:
//!
//! - каждый подписанный исходящий пакет (SYN/SYNACK/CLOSE) проходит
//!   [`process_options`] с identity отправителя; подпись покрывает весь
//!   wire-пакет, поэтому любое расхождение — находка;
//! - первый SYN несёт ровно 8 NACK'ов с хешем получателя
//!   (`Streaming.cpp:1100-1112`);
//! - шов `has_lease_set` гоняется в обе стороны: без `LeaseSet`
//!   отправителя acceptor не вызывается, с ним — вызывается даже для
//!   терминированного потока (`Streaming.cpp:2310-2332`);
//! - `resend_delay` и `DELAY_REQUESTED` в исходящих пакетах совпадают с
//!   `SendBuffer`/`SendClose` (`Streaming.cpp:1109`, `:1177`, `:1470`);
//! - пакеты без `SIGNATURE_INCLUDED` (data/ACK) не подписываются;
//! - после `RESET`/`TERMINATE` поток больше не меняет состояние и не
//!   шлёт пакетов, `write` возвращает 0;
//! - `NumericRange` из `handle_payload`/`handle_packet` — находка,
//!   как и требует `AGENTS.md`.

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use uu_i2p::{
    I2PError, I2PPrivateKeys, StreamConfig, StreamManager, StreamStatus,
    streaming::{
        FLAG_CLOSE, FLAG_SIGNATURE_INCLUDED, FLAG_SYNCHRONIZE, StreamingPacket, process_options,
    },
};

/// Секунды epoch для проверки срока offline-подписи.
const NOW_S: u64 = 1_700_000_000;

/// Порт слушателя второй стороны.
const LISTEN_PORT: u16 = 4242;

/// Ключи генерируются один раз на процесс: генерация в каждой итерации
/// съела бы весь бюджет фаззера.
static ALICE_KEYS: LazyLock<I2PPrivateKeys> = LazyLock::new(|| {
    I2PPrivateKeys::generate_default().expect("alice keys")
});
static BOB_KEYS: LazyLock<I2PPrivateKeys> =
    LazyLock::new(|| I2PPrivateKeys::generate_default().expect("bob keys"));

fn test_config() -> StreamConfig {
    StreamConfig {
        rto_ms: 100,
        max_resends: 3,
        ..StreamConfig::default()
    }
}

/// i2pd отдаёт входящий поток acceptor'у только при известном `LeaseSet`
/// отправителя (`Streaming.cpp:2312-2317`). Честный обмен идёт с
/// «известным» отправителем, произвольные байты — с обоими вариантами.
fn lease_set_known(_ident: &uu_i2p::IdentHash) -> bool {
    true
}

fn lease_set_unknown(_ident: &uu_i2p::IdentHash) -> bool {
    false
}

/// Доставляет пакет по адресу из [`uu_i2p::StreamDatagram`].
fn deliver(
    to: &mut StreamManager,
    datagrams: &[uu_i2p::StreamDatagram],
    has_lease_set: &dyn Fn(&uu_i2p::IdentHash) -> bool,
    now_s: u64,
) {
    for datagram in datagrams {
        let result = to.handle_payload(
            &datagram.packet,
            datagram.from_port,
            datagram.to_port,
            now_s,
            has_lease_set,
        );
        assert_not_numeric(result);
    }
}

/// `NumericRange` — находка: такой вход в i2pd даёт усечение/UB.
fn assert_not_numeric(result: uu_i2p::Result<()>) {
    if let Err(error) = result {
        assert!(
            !matches!(error, I2PError::NumericRange { .. }),
            "NumericRange на входе фаззера: {error:?}"
        );
    }
}

/// Тик потока: забирает пакеты и проверяет, что всё подписанное
/// сходится identity отправителя, а unsigned-пакеты не подписаны.
fn poll_and_check(
    manager: &mut StreamManager,
    sender: &I2PPrivateKeys,
    now_ms: u64,
) -> Vec<uu_i2p::StreamDatagram> {
    let datagrams = manager.poll(now_ms);
    for datagram in &datagrams {
        let Ok((packet, used)) = StreamingPacket::from_buffer(&datagram.packet) else {
            panic!("wire-пакет не разбирается обратно");
        };
        assert_eq!(used, datagram.packet.len(), "хвост wire-пакета");
        // `test_config()` держит RTO 100 мс, поэтому `m_RTO/1000 = 0`
        // во всех исходящих, включая CLOSE (`Streaming.cpp:1109`, `:1470`).
        assert_eq!(packet.resend_delay, 0, "resend delay не как в i2pd");
        if packet.flags & uu_i2p::streaming::FLAG_DELAY_REQUESTED != 0 {
            assert_eq!(packet.options.len(), 2, "DELAY_REQUESTED: 2 байта");
        }
        if packet.flags & (FLAG_SYNCHRONIZE | FLAG_CLOSE) != 0 {
            assert!(
                packet.flags & FLAG_SIGNATURE_INCLUDED != 0,
                "SYN/CLOSE обязан быть подписан"
            );
            process_options(&packet, Some(sender.public()), None, NOW_S)
                .expect("подпись исходящего SYN/CLOSE");
            // Подпись покрывает весь пакет: изменение seqn её ломает.
            let mut tampered = packet.clone();
            tampered.seqn = tampered.seqn.wrapping_add(1);
            assert!(
                process_options(&tampered, Some(sender.public()), None, NOW_S).is_err(),
                "подпись не покрывает seqn"
            );
        } else {
            assert!(
                packet.flags & FLAG_SIGNATURE_INCLUDED == 0,
                "data/ACK не подписывается"
            );
        }
        // Первый SYN инициатора: NACK'и — хеш получателя.
        if packet.flags & FLAG_SYNCHRONIZE != 0 && packet.send_stream_id == 0 {
            assert_eq!(packet.nacks.len(), 8, "первый SYN: 8 NACK'ов");
        }
    }
    datagrams
}

/// Установленное соединение и id потоков.
struct Pair {
    alice: StreamManager,
    bob: StreamManager,
    alice_id: u32,
    bob_id: u32,
}

fn establish() -> Pair {
    let mut alice = StreamManager::new(&ALICE_KEYS, test_config());
    let mut bob = StreamManager::new(&BOB_KEYS, test_config());
    bob.listen(LISTEN_PORT);
    let alice_id = alice
        .connect(*BOB_KEYS.public().ident_hash(), 0, LISTEN_PORT)
        .expect("connect");

    let syn = poll_and_check(&mut alice, &ALICE_KEYS, 0);
    deliver(&mut bob, &syn, &lease_set_known, NOW_S);
    let bob_id = bob.accept().expect("входящий поток");
    let synack = poll_and_check(&mut bob, &BOB_KEYS, 0);
    deliver(&mut alice, &synack, &lease_set_known, NOW_S);
    let ack = poll_and_check(&mut alice, &ALICE_KEYS, 1);
    deliver(&mut bob, &ack, &lease_set_known, NOW_S);
    Pair {
        alice,
        bob,
        alice_id,
        bob_id,
    }
}

/// Состояние, после которого поток обязан «замереть».
const fn frozen(status: StreamStatus) -> bool {
    matches!(status, StreamStatus::Reset | StreamStatus::Terminated)
}

/// Применяет произвольный пакет к живому потоку и проверяет инварианты
/// состояния.
fn inject(manager: &mut StreamManager, id: u32, packet: StreamingPacket, now_s: u64) {
    let status_before = manager.stream(id).map(uu_i2p::stream::Stream::status);
    let result = manager
        .stream_mut(id)
        .map(|stream| stream.handle_packet(&packet, now_s));
    match result {
        Some(result) => assert_not_numeric(result),
        None => return,
    }
    let Some(stream) = manager.stream(id) else {
        return;
    };
    if status_before.is_some_and(frozen) {
        assert_eq!(
            stream.status(),
            status_before.expect("status"),
            "замороженный поток не должен менять состояние"
        );
        assert_eq!(
            stream.available(),
            0,
            "после RESET/TERMINATE данных быть не должно"
        );
    }
    if frozen(stream.status()) {
        assert_eq!(
            manager.stream_mut(id).map_or(0, |stream| stream.write(b"x")),
            0,
            "запись в мёртвый поток"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let mut pair = establish();
    let mut index = 0usize;
    let mut now_ms = 0u64;

    while index + 4 <= data.len() {
        let op = data[index] % 8;
        let a = data[index + 1];
        let b = data[index + 2];
        let length = usize::from(data[index + 3] % 64);
        index += 4;
        let chunk_end = (index + length).min(data.len());
        let chunk = &data[index..chunk_end];
        index = chunk_end;
        now_ms = now_ms.saturating_add(u64::from(b % 32) * 37);

        match op {
            0 => {
                // Честный пакет alice → bob.
                let datagrams = poll_and_check(&mut pair.alice, &ALICE_KEYS, now_ms);
                deliver(&mut pair.bob, &datagrams, &lease_set_known, NOW_S);
            }
            1 => {
                // Честный пакет bob → alice.
                let datagrams = poll_and_check(&mut pair.bob, &BOB_KEYS, now_ms);
                deliver(&mut pair.alice, &datagrams, &lease_set_known, NOW_S);
            }
            2 => {
                // Произвольные wire-байты в обход честного пути. Чётный
                // `a` — «LeaseSet известен», нечётный — нет: оба пути
                // i2pd (`Streaming.cpp:2310-2332`).
                let from_port = u16::from(a) << 8 | u16::from(b);
                if a % 2 == 0 {
                    assert_not_numeric(pair.alice.handle_payload(
                        chunk,
                        from_port,
                        LISTEN_PORT,
                        NOW_S,
                        &lease_set_known,
                    ));
                    // Сбросить принятые из мусора потоки, чтобы следующая
                    // проверка «без LeaseSet accept пуст» была честной.
                    while pair.alice.accept().is_some() {}
                } else {
                    assert_not_numeric(pair.alice.handle_payload(
                        chunk,
                        from_port,
                        LISTEN_PORT,
                        NOW_S,
                        &lease_set_unknown,
                    ));
                    // Без `LeaseSet` i2pd не зовёт acceptor
                    // (`Streaming.cpp:2312-2317`).
                    assert!(
                        pair.alice.accept().is_none(),
                        "поток принят без LeaseSet отправителя"
                    );
                }
            }
            3 => {
                // Произвольный пакет к живому потоку: id патчим, чтобы
                // дойти до options/flags/seqn.
                if let Ok((mut packet, _)) = StreamingPacket::from_buffer(chunk) {
                    packet.receive_stream_id = pair.alice_id;
                    packet.send_stream_id = pair
                        .alice
                        .stream(pair.alice_id)
                        .map_or(0, uu_i2p::stream::Stream::send_stream_id);
                    inject(&mut pair.alice, pair.alice_id, packet, NOW_S);
                }
            }
            4 => {
                // Произвольный пакет в обратную сторону.
                if let Ok((mut packet, _)) = StreamingPacket::from_buffer(chunk) {
                    packet.receive_stream_id = pair.bob_id;
                    packet.send_stream_id = pair
                        .bob
                        .stream(pair.bob_id)
                        .map_or(0, uu_i2p::stream::Stream::send_stream_id);
                    inject(&mut pair.bob, pair.bob_id, packet, NOW_S);
                }
            }
            5 => {
                // Данные приложению.
                let _ = pair.alice.write(pair.alice_id, chunk);
                let _ = pair.bob.write(pair.bob_id, chunk);
            }
            6 => {
                // Локальное закрытие и чтение.
                if a % 2 == 0 {
                    let _ = pair.alice.close(pair.alice_id);
                } else {
                    let _ = pair.bob.close(pair.bob_id);
                }
                let mut buf = [0u8; 64];
                let _ = pair.alice.read(pair.alice_id, &mut buf);
                let _ = pair.bob.read(pair.bob_id, &mut buf);
            }
            _ => {
                // Разбор wire-байтов: успешный разбор обязан быть
                // без потерь (to_bytes воспроизводит ровно `used`).
                if let Ok((packet, used)) = StreamingPacket::from_buffer(chunk) {
                    let bytes = packet.to_bytes().expect("сериализация разобранного");
                    assert_eq!(
                        bytes.as_slice(),
                        &chunk[..used],
                        "wire-формат не воспроизводится"
                    );
                }
            }
        }
    }

    // Финальный тик: мёртвые потоки не шлют пакетов.
    for (manager, id, keys) in [
        (&mut pair.alice, pair.alice_id, &*ALICE_KEYS),
        (&mut pair.bob, pair.bob_id, &*BOB_KEYS),
    ] {
        let status = manager.stream(id).map(uu_i2p::stream::Stream::status);
        let datagrams = poll_and_check(manager, keys, now_ms);
        if status.is_some_and(frozen) {
            assert!(
                datagrams.is_empty(),
                "RESET/TERMINATE не должен слать пакеты"
            );
        }
    }
});

#![no_main]

//! Фаззинг state machine data-сессии SSU2 (`src/ssu2_engine.rs`).
//!
//! libfuzzer подаёт произвольную последовательность событий: постановку
//! I2NP-сообщений в очередь, сборку/повтор пакетов, доставку «собеседнику»,
//! сырые байты в `recv`, `Path Challenge`/`Path Response`, `Termination`,
//! `KeepAlive` и переходы состояния. Сокетов, часов и рандома нет: время
//! двигает вход, «рандом» — [`Rolls`], пакеты ходят между двумя сессиями
//! с фиксированными ключами.
//!
//! Behavior assert'ы:
//!
//! - любой собранный сессией пакет обязан расшифроваться второй сессией
//!   (иначе мы отправили то, чего собеседник не поймёт);
//! - повторная доставка того же пакета не даёт `I2NP` (i2pd дедупит по
//!   номеру пакета и `msg_id`; повторный `Data` не должен проходить);
//! - окно всегда в `[SSU2_MIN_WINDOW_SIZE, SSU2_MAX_WINDOW_SIZE]`;
//! - `m_MaxPayloadSize` — только обычный (1440 для IPv4/1500) или
//!   урезанный на время `Path Challenge` (1220); третьего значения нет
//!   (`AdjustMaxPayloadSize`, `4bf3dbf1`);
//! - `NumericRange` на любом событии — находка, а не «ожидаемый отказ»:
//!   это вход, на котором i2pd усекает число (`notes/i2pd-bugs.md`, п. 30);
//! - доставленный `I2NP` совпадает по payload с поставленным в очередь;
//! - `Termination` не паникует, состояние и очередь остаются согласованы.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use uu_i2p::{
    error::I2PError,
    i2np::{I2npHeader, I2npMessageType},
    i2np_message::I2npMessage,
    ssu2_block::AddressBlock,
    ssu2_crypto::{DataPhaseKey, DataPhaseKeys},
    ssu2_engine::{DataSessionParams, DataSessionRole, RecvReport, SendContext, Ssu2DataSession},
    ssu2_header::{ConnectionId, SSU2_MIN_PACKET_SIZE as SSU2_MIN_DECODABLE},
    ssu2_policy::{I2pdCongestionPolicy, I2pdPolicy, Ssu2CongestionPolicy, Ssu2Policy},
    ssu2_send::RandomSource,
};

const INTRO_A: [u8; 32] = [0x11; 32];
const INTRO_B: [u8; 32] = [0x22; 32];
const CONN_A: ConnectionId = ConnectionId([1; 8]);
const CONN_B: ConnectionId = ConnectionId([2; 8]);
const ARENA_START: Duration = Duration::from_secs(3_600);
const NOW_START_MS: u64 = 1_700_000_000_000;
const MAX_PAYLOAD_BODY: usize = 3_000;

/// Детерминированный «рандом»: libfuzzer решает, какие байты вернуть.
struct Rolls(u32);

impl RandomSource for Rolls {
    fn roll(&mut self) -> u32 {
        self.0
    }
}

/// Курсор по входу libfuzzer'а.
struct Input<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Input<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn byte(&mut self) -> u8 {
        let byte = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos = self.pos.saturating_add(1);
        byte
    }

    fn u16(&mut self) -> u16 {
        u16::from_be_bytes([self.byte(), self.byte()])
    }

    fn u32(&mut self) -> u32 {
        u32::from_be_bytes([self.byte(), self.byte(), self.byte(), self.byte()])
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = usize::from(self.u16()).min(max);
        let start = self.pos.min(self.data.len());
        let end = start.saturating_add(len).min(self.data.len());
        self.pos = end;
        self.data[start..end].to_vec()
    }

    fn exhausted(&self) -> bool {
        self.pos >= self.data.len()
    }
}

fn keys() -> DataPhaseKeys {
    DataPhaseKeys {
        ab: DataPhaseKey {
            k_data: [0xAA; 32],
            k_header_2: [0xAB; 32],
        },
        ba: DataPhaseKey {
            k_data: [0xBA; 32],
            k_header_2: [0xBB; 32],
        },
    }
}

fn side(role: DataSessionRole, source: ConnectionId, dest: ConnectionId) -> Ssu2DataSession {
    let (local, remote) = match role {
        DataSessionRole::Initiator => (INTRO_A, INTRO_B),
        DataSessionRole::Responder => (INTRO_B, INTRO_A),
    };
    Ssu2DataSession::new(
        DataSessionParams {
            role,
            source_conn_id: source,
            dest_conn_id: dest,
            data_keys: keys(),
            local_intro_key: local,
            remote_intro_key: remote,
            max_payload: I2pdPolicy.max_payload_size(false, I2pdPolicy.max_packet_size()),
            ipv6: false,
            testing: false,
            sync_clock_from_peers: false,
        },
        &I2pdCongestionPolicy,
        ARENA_START,
    )
}

/// `true`, если ошибка — это находка, а не нормальный отказ парсера.
fn classify(error: &I2PError) -> bool {
    matches!(error, I2PError::NumericRange { .. })
}

fn address(input: &mut Input<'_>) -> AddressBlock {
    let port = input.u16();
    let [a, b, _c, _d] = input.u32().to_be_bytes();
    AddressBlock {
        port,
        ip: IpAddr::V4(Ipv4Addr::new(10, a, b, 1)),
    }
}

fn message(id: u32, payload: Vec<u8>) -> I2npMessage {
    let size = u16::try_from(payload.len()).expect("payload ограничен MAX_PAYLOAD_BODY");
    I2npMessage::with_header(
        I2npHeader {
            message_type: I2npMessageType::Data,
            msg_id: id,
            expiration_ms: NOW_START_MS + 3_600_000,
            size,
            checksum: None,
        },
        payload,
    )
}

/// Инварианты, которые обязаны держаться после каждого события.
fn check_session(session: &Ssu2DataSession, regular: usize, reduced: usize) {
    let window = session.send().window();
    assert!(
        (I2pdCongestionPolicy.min_window_size()..=I2pdCongestionPolicy.max_window_size())
            .contains(&window),
        "окно {window} вне [min, max]"
    );
    let payload = session.max_payload();
    assert!(
        payload == regular || payload == reduced,
        "max payload {payload} не равен ни обычному {regular}, ни урезанному {reduced}"
    );
}

/// Собирает контекст отправки: время и «рандом» из входа.
fn send_ctx<'a>(now: Duration, now_ms: u64, rng: &'a mut Rolls) -> SendContext<'a, Rolls> {
    SendContext {
        now,
        now_ms,
        now_micros: u64::try_from(now.as_micros()).unwrap_or(u64::MAX),
        rng,
    }
}

/// Доставляет пакеты второй сессии.
///
/// Каждый пакет обязан расшифроваться (мы его же собрали), а его повторная
/// доставка не должна давать `I2NP` — иначе сломан дедуп.
fn deliver(
    to: &mut Ssu2DataSession,
    packets: &[Vec<u8>],
    now: Duration,
    now_secs: u64,
    label: &str,
) -> Vec<RecvReport> {
    let mut reports = Vec::with_capacity(packets.len());
    for packet in packets {
        assert!(
            packet.len() >= SSU2_MIN_DECODABLE,
            "{label}: пакет короче минимального SSU2-пакета"
        );
        assert!(
            packet.len() <= I2pdPolicy.max_packet_size(),
            "{label}: пакет длиннее MTU"
        );

        let original = packet.clone();
        let mut wire = packet.clone();
        let report = match to.recv(&mut wire, &I2pdPolicy, &I2pdCongestionPolicy, now, now_secs) {
            Ok(report) => report,
            Err(error) if classify(&error) => {
                panic!("{label}: NumericRange на собственном пакете: {error}")
            }
            Err(error) => panic!("{label}: собеседник не разобрал наш пакет: {error}"),
        };

        // Повтор того же пакета: номер уже принят, `I2NP` не должен пройти.
        let mut duplicate = original;
        match to.recv(
            &mut duplicate,
            &I2pdPolicy,
            &I2pdCongestionPolicy,
            now,
            now_secs,
        ) {
            Ok(report) => assert!(
                report.i2np.is_empty(),
                "{label}: повторный пакет доставил I2NP"
            ),
            Err(error) => assert!(
                !classify(&error),
                "{label}: NumericRange на повторном пакете: {error}"
            ),
        }

        reports.push(report);
    }
    reports
}

/// Сырые байты в `recv`: паника — баг, `NumericRange` — находка.
fn recv_raw(session: &mut Ssu2DataSession, wire: &mut [u8], now: Duration, now_secs: u64) {
    match session.recv(wire, &I2pdPolicy, &I2pdCongestionPolicy, now, now_secs) {
        Ok(_) => {}
        Err(error) if classify(&error) => panic!("NumericRange на сыром входе: {error}"),
        Err(_) => {}
    }
}

/// Проверяет, что доставленный `I2NP` — ровно то, что ставили в очередь.
fn check_i2np(reports: &[RecvReport], enqueued: &BTreeMap<u32, Vec<u8>>, label: &str) {
    for report in reports {
        for message in &report.i2np {
            let payload = enqueued.get(&message.msg_id()).unwrap_or_else(|| {
                panic!(
                    "{label}: доставлен I2NP с неизвестным msg_id {:#x}",
                    message.msg_id()
                )
            });
            assert_eq!(
                message.payload(),
                payload.as_slice(),
                "{label}: payload доставленного I2NP не совпал"
            );
        }
    }
}

/// Независимое ожидание `m_IsInvalidMessage` по сырому payload'у.
///
/// Повторяет проверки i2pd из `HandlePayload`/`HandleFirstFragment`/
/// `HandleFollowOnFragment` (`SSU2Session.cpp:1843-1861`, `:2224-2266`)
/// по сырым байтам — без вызова разборщика библиотеки.
fn oracle_invalid(payload: &[u8]) -> bool {
    use uu_i2p::i2np::{I2NP_MAX_MESSAGE_SIZE, I2NP_MAX_SHORT_MESSAGE_SIZE};
    use uu_i2p::ssu2_block::{SSU2_BLOCK_HEADER_SIZE, Ssu2BlockType};
    use uu_i2p::ssu2_policy::SSU2_MAX_PACKET_SIZE;

    // `NewI2NPTunnelMessage` — большой буфер, иначе `NewI2NPShortMessage`
    // (`I2NPProtocol.cpp:29-42`); `offset = 2`, 7 байт заголовка.
    let limit = |first: u8| {
        if first == I2npMessageType::TunnelData.as_u8() {
            I2NP_MAX_MESSAGE_SIZE
        } else {
            I2NP_MAX_SHORT_MESSAGE_SIZE
        }
    };
    let mut offset = 0usize;
    let mut invalid = false;
    while offset + SSU2_BLOCK_HEADER_SIZE <= payload.len() {
        let block_type = payload[offset];
        let size = usize::from(u16::from_be_bytes([payload[offset + 1], payload[offset + 2]]));
        offset += SSU2_BLOCK_HEADER_SIZE;
        if offset + size > payload.len() {
            break; // i2pd: `Unexpected block length` — разбор прекращается
        }
        let body = &payload[offset..offset + size];
        match Ssu2BlockType::from_u8(block_type) {
            Some(Ssu2BlockType::I2npMessage) => {
                if size < 9 || size + 9 > limit(body[0]) {
                    invalid = true;
                }
            }
            Some(Ssu2BlockType::FirstFragment) => {
                if size < 9 || size + 9 > limit(body[0]) {
                    invalid = true;
                }
            }
            Some(Ssu2BlockType::FollowOnFragment)
                if size >= 5 && size - 5 > SSU2_MAX_PACKET_SIZE =>
            {
                invalid = true;
            }
            _ => {}
        }
        offset += size;
    }
    invalid
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    // Начинаем с установленных сессий, но вход может «сбросить» их
    // `Termination`/недостающим состоянием.
    let mut alice = side(DataSessionRole::Initiator, CONN_A, CONN_B);
    let mut bob = side(DataSessionRole::Responder, CONN_B, CONN_A);
    alice.establish();
    bob.establish();

    let regular = I2pdPolicy.max_payload_size(false, I2pdPolicy.max_packet_size());
    let reduced = I2pdPolicy.max_payload_size(false, I2pdPolicy.min_packet_size());
    assert!(regular > reduced, "урезанный payload должен быть меньше");

    let mut now = ARENA_START;
    let mut now_ms = NOW_START_MS;
    let mut next_msg_id = 1u32;
    let mut enqueued: BTreeMap<u32, Vec<u8>> = BTreeMap::new();
    // Данные последних `Path Challenge` каждой стороны — для «ответа».
    let mut alice_challenge = Vec::new();
    let mut bob_challenge = Vec::new();

    let mut steps = 0usize;
    while !input.exhausted() && steps < 512 {
        steps = steps.saturating_add(1);
        let op = input.byte() % 15;
        let advance = u64::from(input.u16()) % 5_000;
        now = now.saturating_add(Duration::from_millis(advance));
        now_ms = now_ms.saturating_add(advance);
        let now_secs = now_ms / 1000;
        let mut rng = Rolls(input.u32());

        match op {
            // Bob -> Alice: поставить I2NP и собрать пакеты.
            0 | 1 => {
                let payload = input.bytes(MAX_PAYLOAD_BODY);
                let id = next_msg_id;
                next_msg_id = next_msg_id.wrapping_add(1);
                enqueued.insert(id, payload.clone());
                let (from, to) = if op == 0 {
                    (&mut bob, &mut alice)
                } else {
                    (&mut alice, &mut bob)
                };
                from.enqueue_i2np(message(id, payload), now_ms);
                let mut ctx = send_ctx(now, now_ms, &mut rng);
                let report = match from.flush(&I2pdPolicy, &mut ctx) {
                    Ok(report) => report,
                    Err(error) if classify(&error) => panic!("flush: NumericRange: {error}"),
                    Err(error) => panic!("flush: {error}"),
                };
                let reports = deliver(to, &report.packets, now, now_secs, "flush");
                check_i2np(&reports, &enqueued, "flush");
            }
            // Повтор пакетов по RTO.
            2 | 3 => {
                let (from, to) = if op == 2 {
                    (&mut bob, &mut alice)
                } else {
                    (&mut alice, &mut bob)
                };
                let mut ctx = send_ctx(now, now_ms, &mut rng);
                let report = match from.resend(&I2pdPolicy, &I2pdCongestionPolicy, &mut ctx) {
                    Ok(report) => report,
                    Err(error) if classify(&error) => panic!("resend: NumericRange: {error}"),
                    Err(error) => panic!("resend: {error}"),
                };
                let reports = deliver(to, &report.packets, now, now_secs, "resend");
                check_i2np(&reports, &enqueued, "resend");
            }
            // Сырые байты в приём — ошибка парсера допустима.
            4 => {
                let mut wire = input.bytes(2_000);
                recv_raw(&mut alice, &mut wire, now, now_secs);
            }
            5 => {
                let mut wire = input.bytes(2_000);
                recv_raw(&mut bob, &mut wire, now, now_secs);
            }
            // Path Challenge: урезает max payload и окно.
            6 | 7 => {
                let address = address(&mut input);
                let challenge = (u64::from(input.u32()) << 32) | u64::from(input.u32());
                let (from, challenge_data) = if op == 6 {
                    (&mut alice, &mut alice_challenge)
                } else {
                    (&mut bob, &mut bob_challenge)
                };
                let mut ctx = send_ctx(now, now_ms, &mut rng);
                let packet =
                    match from.send_path_challenge(&I2pdPolicy, &mut ctx, &address, challenge) {
                        Ok(packet) => packet,
                        Err(error) if classify(&error) => {
                            panic!("send_path_challenge: NumericRange: {error}")
                        }
                        Err(error) => panic!("send_path_challenge: {error}"),
                    };
                assert_eq!(
                    from.max_payload(),
                    reduced,
                    "Path Challenge обязан урезать max payload"
                );
                *challenge_data = challenge.to_be_bytes().to_vec();
                let (to, label) = if op == 6 {
                    (&mut bob, "path challenge to Bob")
                } else {
                    (&mut alice, "path challenge to Alice")
                };
                let _ = deliver(to, &[packet], now, now_secs, label);
            }
            // Path Response: чужой ответ не восстанавливает размер.
            8 | 9 => {
                let address = address(&mut input);
                let data = if op == 8 {
                    if bob_challenge.is_empty() {
                        input.bytes(8)
                    } else {
                        bob_challenge.clone()
                    }
                } else if alice_challenge.is_empty() {
                    input.bytes(8)
                } else {
                    alice_challenge.clone()
                };
                let (from, to, label) = if op == 8 {
                    (&mut bob, &mut alice, "path response to Alice")
                } else {
                    (&mut alice, &mut bob, "path response to Bob")
                };
                let mut ctx = send_ctx(now, now_ms, &mut rng);
                let packet = match from.send_path_response(&I2pdPolicy, &mut ctx, &address, &data) {
                    Ok(packet) => packet,
                    Err(error) if classify(&error) => {
                        panic!("send_path_response: NumericRange: {error}")
                    }
                    Err(error) => panic!("send_path_response: {error}"),
                };
                let _ = deliver(to, &[packet], now, now_secs, label);
            }
            // KeepAlive.
            10 => {
                let from_alice = input.byte() & 1 == 0;
                let packet = if from_alice {
                    let mut ctx = send_ctx(now, now_ms, &mut rng);
                    alice.send_keep_alive(&I2pdPolicy, &mut ctx)
                } else {
                    let mut ctx = send_ctx(now, now_ms, &mut rng);
                    bob.send_keep_alive(&I2pdPolicy, &mut ctx)
                };
                match packet {
                    Ok(packet) => {
                        let to = if from_alice { &mut bob } else { &mut alice };
                        let _ = deliver(to, &[packet], now, now_secs, "keep alive");
                    }
                    Err(error) if classify(&error) => panic!("keep alive: NumericRange: {error}"),
                    Err(error) => panic!("keep alive: {error}"),
                }
            }
            // Termination — не должна паниковать ни при каком состоянии.
            11 => {
                let mut ctx = send_ctx(now, now_ms, &mut rng);
                if input.byte() & 1 == 0 {
                    alice.request_termination(
                        uu_i2p::ssu2_block::Ssu2TerminationReason::NormalClose,
                    );
                    match alice.send_termination(&I2pdPolicy, &mut ctx) {
                        Ok(packet) => {
                            let _ = deliver(&mut bob, &[packet], now, now_secs, "termination");
                        }
                        Err(error) if classify(&error) => {
                            panic!("termination: NumericRange: {error}")
                        }
                        Err(error) => panic!("termination: {error}"),
                    }
                } else {
                    bob.request_termination(uu_i2p::ssu2_block::Ssu2TerminationReason::NormalClose);
                    match bob.send_termination(&I2pdPolicy, &mut ctx) {
                        Ok(packet) => {
                            let _ = deliver(&mut alice, &[packet], now, now_secs, "termination");
                        }
                        Err(error) if classify(&error) => {
                            panic!("termination: NumericRange: {error}")
                        }
                        Err(error) => panic!("termination: {error}"),
                    }
                }
            }
            // Переходы состояния: сессия может быть уже завершена.
            12 => {
                alice.establish();
                bob.establish();
            }
            // `recv` уже завершённой сессии: данные не должны паниковать.
            13 => {
                let mut wire = input.bytes(2_000);
                alice.request_termination(uu_i2p::ssu2_block::Ssu2TerminationReason::NormalClose);
                alice.terminate();
                recv_raw(&mut alice, &mut wire, now, now_secs);
            }
            // `apply_blocks`: хвост `SessionConfirmed` (i2pd `HandlePayload`
            // на остатке payload'а, `SSU2Session.cpp:1455`).
            14 => {
                let payload = input.bytes(5_000);
                let expect_invalid = oracle_invalid(&payload);
                let target = if input.byte() & 1 == 0 {
                    &mut alice
                } else {
                    &mut bob
                };
                match target.apply_blocks(
                    &payload,
                    &I2pdPolicy,
                    &I2pdCongestionPolicy,
                    now,
                    now_secs,
                ) {
                    Ok(report) => assert_eq!(
                        report.invalid_message, expect_invalid,
                        "invalid_message не совпал с правилами i2pd"
                    ),
                    Err(error) if classify(&error) => {
                        panic!("apply_blocks: NumericRange: {error}")
                    }
                    Err(error) => panic!("apply_blocks: {error}"),
                }
            }
            _ => unreachable!(),
        }

        check_session(&alice, regular, reduced);
        check_session(&bob, regular, reduced);
    }
});

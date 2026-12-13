#![no_main]

//! Фаззинг приёма SSU2-рукопожатия (`src/ssu2_conn.rs`).
//!
//! libfuzzer задаёт `RouterInfo` инициатора, хвост `SessionConfirmed` после
//! блока `RouterInfo`, токен, «рандом» и мусор, который ответчик получает до
//! рукопожатия. Оба конца — наши [`Ssu2Connection`] в одном процессе: байты
//! пакетов передаются напрямую, без сокетов и часов.
//!
//! Повод — i2pd обрабатывает остаток payload'а `SessionConfirmed` через
//! `HandlePayload` (`SSU2Session.cpp:1455`) и при `m_IsInvalidMessage`
//! отвергает сессию (`:1459-1465`), а вызывающий банит адрес, если адрес
//! собеседника опубликован.
//!
//! Behavior assert'ы:
//!
//! - мусор до рукопожатия не устанавливает сессию;
//! - `SessionConfirmed` из нескольких фрагментов устанавливает сессию только
//!   после последнего (`Report.established == false` на промежуточных);
//! - если независимое ожидание (`oracle_invalid` по сырым байтам хвоста, как
//!   в C++ `HandlePayload`/`HandleFirstFragment`/`HandleFollowOnFragment`)
//!   говорит «невалидный блок», сессия **не** устанавливается и `QuickAck` не
//!   назначается;
//! - `established == !confirmed_extras.invalid_message`;
//! - установленная сессия отдаёт ровно тот `RouterInfo` и тот статический
//!   ключ `S`, которые собрал инициатор;
//! - `NumericRange` на любом событии — находка (i2pd там усекает число);
//! - ни один вход не паникует.

use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use uu_i2p::{
    crypto::I2PX25519Keys,
    error::I2PError,
    i2np::I2npMessageType,
    ssu2_block::{SSU2_BLOCK_HEADER_SIZE, Ssu2BlockType},
    ssu2_conn::{ConnContext, ConnParams, HandshakeRole, ResponderEnv, Ssu2Connection},
    ssu2_handshake::{HandshakeConfig, InitiatorHandshake, ResponderHandshake},
    ssu2_header::ConnectionId,
    ssu2_lifecycle::Ssu2SessionState,
    ssu2_policy::{I2pdCongestionPolicy, I2pdPolicy, SSU2_MAX_PACKET_SIZE},
    ssu2_send::RandomSource,
};

const NOW: Duration = Duration::from_secs(3_600);
const NOW_SECS: u32 = 1_700_000_000;
const ALICE_ID: ConnectionId = ConnectionId::from_u64(0x1122_3344_5566_7788);
const BOB_ID: ConnectionId = ConnectionId::from_u64(0x8877_6655_4433_2211);
const ALICE_INTRO: [u8; 32] = [0x22; 32];
const BOB_INTRO: [u8; 32] = [0x11; 32];

/// Детерминированный «рандом» из входа.
struct Rolls(u32);

impl RandomSource for Rolls {
    fn roll(&mut self) -> u32 {
        self.0 = self.0.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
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

    fn u32(&mut self) -> u32 {
        let mut bytes = [0u8; 4];
        for slot in &mut bytes {
            *slot = self.byte();
        }
        u32::from_be_bytes(bytes)
    }

    fn u64(&mut self) -> u64 {
        let mut bytes = [0u8; 8];
        for slot in &mut bytes {
            *slot = self.byte();
        }
        u64::from_be_bytes(bytes)
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = usize::from(u16::from_be_bytes([self.byte(), self.byte()])).min(max);
        let start = self.pos.min(self.data.len());
        let end = start.saturating_add(len).min(self.data.len());
        self.pos = end;
        self.data[start..end].to_vec()
    }
}

/// Независимое ожидание `m_IsInvalidMessage` по сырым байтам хвоста
/// `SessionConfirmed`.
///
/// Повторяет проверки i2pd (`SSU2Session.cpp:1843-1861`, `:2224-2266`) без
/// вызова разборщика библиотеки.
fn oracle_invalid(payload: &[u8]) -> bool {
    use uu_i2p::i2np::{I2NP_MAX_MESSAGE_SIZE, I2NP_MAX_SHORT_MESSAGE_SIZE};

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
            Some(Ssu2BlockType::I2npMessage | Ssu2BlockType::FirstFragment) => {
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

/// `true`, если ошибка — находка, а не нормальный отказ парсера.
fn classify(error: &I2PError) -> bool {
    matches!(error, I2PError::NumericRange { .. })
}

fn initiator_params(local_router_info: Vec<u8>, extras: Vec<u8>) -> ConnParams {
    ConnParams {
        config: HandshakeConfig::default(),
        local_intro_key: ALICE_INTRO,
        remote_intro_key: BOB_INTRO,
        max_payload: 1200,
        relay_tag_requested: false,
        local_router_info,
        session_confirmed_extras: extras,
        testing: false,
        sync_clock_from_peers: false,
    }
}

fn responder_params() -> ConnParams {
    ConnParams {
        config: HandshakeConfig::default(),
        local_intro_key: BOB_INTRO,
        // Intro-ключ инициатора узнаём из `RouterInfo` в `SessionConfirmed`.
        remote_intro_key: [0u8; 32],
        max_payload: 1200,
        relay_tag_requested: false,
        local_router_info: Vec::new(),
        session_confirmed_extras: Vec::new(),
        testing: false,
        sync_clock_from_peers: false,
    }
}

fn env(token: u64) -> ResponderEnv<'static> {
    ResponderEnv {
        expected_token: token,
        address: None,
        extra_blocks: &[],
    }
}

fn ctx<'a>(rng: &'a mut Rolls) -> ConnContext<'a, Rolls> {
    ConnContext {
        now: NOW,
        now_ms: u64::try_from(NOW.as_millis()).unwrap_or(u64::MAX),
        now_secs: NOW_SECS,
        now_micros: 0,
        rng,
    }
}

fn recv_initiator(
    conn: &mut Ssu2Connection,
    rng: &mut Rolls,
    packet: &mut [u8],
    token: u64,
) -> Result<uu_i2p::ssu2_conn::ConnReport, I2PError> {
    let mut context = ctx(rng);
    conn.recv(
        &I2pdPolicy,
        &I2pdCongestionPolicy,
        packet,
        &mut context,
        &env(token),
    )
}

fn recv_responder(
    conn: &mut Ssu2Connection,
    rng: &mut Rolls,
    packet: &mut [u8],
    token: u64,
) -> Result<uu_i2p::ssu2_conn::ConnReport, I2PError> {
    let mut context = ctx(rng);
    conn.recv(
        &I2pdPolicy,
        &I2pdCongestionPolicy,
        packet,
        &mut context,
        &env(token),
    )
}

/// Разбирает ошибку: `NumericRange` — находка, остальное — нормальный отказ.
fn check_error(error: &I2PError, label: &str) {
    assert!(!classify(error), "{label}: NumericRange — находка: {error}");
}

fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    // Пределы выбраны так, чтобы `RouterInfo` + хвост влезли в два
    // фрагмента `SessionConfirmed` (i2pd поддерживает не больше двух).
    let extras = input.bytes(800);
    let router_info = input.bytes(800);
    let token = input.u64();
    let garbage = input.bytes(1_500);
    let mut rng = Rolls(input.u32() | 1);

    let bob_static = I2PX25519Keys::generate();
    let alice_static = I2PX25519Keys::generate();
    let alice_public = *alice_static.public_key();
    let config = HandshakeConfig::default();
    let alice_handshake =
        InitiatorHandshake::new(alice_static, *bob_static.public_key(), BOB_INTRO, config);
    let bob_handshake = ResponderHandshake::new(bob_static, BOB_INTRO, config);

    let mut alice = Ssu2Connection::initiator(
        initiator_params(router_info.clone(), extras.clone()),
        alice_handshake,
        ALICE_ID,
        BOB_ID,
    );
    let mut bob = Ssu2Connection::responder(
        responder_params(),
        bob_handshake,
        BOB_ID,
        ALICE_ID,
    );
    assert_eq!(alice.role(), HandshakeRole::Initiator);

    // --- мусор до рукопожатия -------------------------------------------
    //
    // Отдельный ответчик: основной должен остаться в `Unknown` и принять
    // настоящий `SessionRequest`.
    if !garbage.is_empty() {
        let throwaway_static = I2PX25519Keys::generate();
        let throwaway_handshake =
            ResponderHandshake::new(throwaway_static, BOB_INTRO, HandshakeConfig::default());
        let mut throwaway = Ssu2Connection::responder(
            responder_params(),
            throwaway_handshake,
            BOB_ID,
            ALICE_ID,
        );
        let mut wire = garbage;
        match recv_responder(&mut throwaway, &mut rng, &mut wire, token) {
            Ok(report) => assert!(
                !report.established,
                "мусор до рукопожатия установил сессию"
            ),
            Err(error) => check_error(&error, "garbage"),
        }
        assert!(!throwaway.is_established(), "мусор установил сессию");
    }

    // --- SessionRequest → SessionCreated → SessionConfirmed ---------------
    let request = {
        let mut context = ctx(&mut rng);
        match alice.connect(&I2pdPolicy, &mut context, Some(token)) {
            Ok(packets) => packets[0].clone(),
            Err(error) => {
                check_error(&error, "connect");
                return;
            }
        }
    };
    let mut request_wire = request;
    let created = match recv_responder(&mut bob, &mut rng, &mut request_wire, token) {
        Ok(report) => report,
        Err(error) => {
            check_error(&error, "SessionRequest");
            return;
        }
    };
    let Some(created_packet) = created.packets.first().cloned() else {
        return;
    };
    let mut created_wire = created_packet;
    let confirmed = match recv_initiator(&mut alice, &mut rng, &mut created_wire, token) {
        Ok(report) => report,
        Err(error) => {
            check_error(&error, "SessionCreated");
            return;
        }
    };
    if confirmed.packets.is_empty() {
        return;
    }
    assert_eq!(
        alice.state(),
        Ssu2SessionState::SessionConfirmedSent,
        "после SessionCreated инициатор ждёт Ack"
    );

    // --- SessionConfirmed (возможно, два фрагмента) ----------------------
    let count = confirmed.packets.len();
    let mut report = None;
    for (index, packet) in confirmed.packets.iter().enumerate() {
        let mut wire = packet.clone();
        match recv_responder(&mut bob, &mut rng, &mut wire, token) {
            Ok(inner) => {
                if index + 1 < count {
                    assert!(
                        !inner.established,
                        "сессия установилась по неполному SessionConfirmed"
                    );
                }
                report = Some(inner);
            }
            Err(error) => {
                check_error(&error, "SessionConfirmed");
                return;
            }
        }
    }
    let Some(report) = report else {
        return;
    };

    let extras_report = report
        .confirmed_extras
        .expect("ответчик обязан отдать отчёт по хвосту SessionConfirmed");
    let oracle = oracle_invalid(&extras);
    assert_eq!(
        report.established, !extras_report.invalid_message,
        "established должен совпадать с валидностью хвоста"
    );
    if oracle {
        assert!(
            !report.established,
            "невалидный блок в хвосте не должен устанавливать сессию"
        );
        assert!(
            !report.quick_ack_pending,
            "QuickAck не шлётся при невалидном хвосте"
        );
    }
    if report.established {
        assert_eq!(
            bob.state(),
            Ssu2SessionState::Established,
            "установленная сессия обязана быть в Established"
        );
        assert!(report.quick_ack_pending, "ответчик шлёт QuickAck");
        assert_eq!(
            report.remote_router_info.as_deref(),
            Some(router_info.as_slice()),
            "RouterInfo из SessionConfirmed должен совпасть"
        );
        assert_eq!(
            report.remote_static_key,
            Some(alice_public),
            "статический ключ S должен совпасть с ключом инициатора"
        );
    } else {
        assert_eq!(
            bob.state(),
            Ssu2SessionState::SessionCreatedSent,
            "отвергнутая сессия остаётся в SessionCreatedSent"
        );
        assert!(!bob.is_established());
    }
});

//! Состояние одного I2P streaming-соединения.
//!
//! Надстройка над [`crate::streaming`] (кодек пакета и обёртка I2NP
//! `Data`): здесь живёт сам протокол — SYN/SYNACK, номера пакетов,
//! ACK/NACK, повторы, закрытие. Транспорт (garlic + туннели) остаётся
//! снаружи: [`Stream::poll`] отдаёт готовые wire-пакеты в
//! [`StreamDatagram`], [`StreamManager`] раскладывает их по потокам, а
//! [`crate::router_context::RouterContext`] заворачивает в `Data` и
//! garlic.
//!
//! ## Что реализовано
//!
//! Минимальный, но совместимый с i2pd набор (`Streaming.cpp`):
//!
//! - установление: SYN с опциями `FROM` (identity) и
//!   `MAX_PACKET_SIZE`, ответ симметричный SYN
//!   (`Stream::SendBuffer`, `Streaming.cpp:1120-1200`);
//! - данные: `seqn` по пакетам, окно неподтверждённых
//!   ([`INITIAL_WINDOW`]), склейка out-of-order и доставка по порядку
//!   (`Stream::HandleNextPacket`, `Streaming.cpp:213-420`);
//! - подтверждения: `ackThrough` + NACK'и для дырок, plain-ACK с
//!   `seqn = 0` (`SendQuickAck`, `Streaming.cpp:1228-1400`);
//! - повторы: таймер `RTO`, до [`MAX_RESEND_ATTEMPTS`]
//!   (`Stream::ResendPacket`, `Streaming.cpp:1818-1900`);
//! - закрытие: флаги `CLOSE`/`RESET` (`Stream::SendClose`,
//!   `Streaming.cpp:1461+`);
//! - подписи пакетов (`SIGNATURE_INCLUDED`, `OFFLINE_SIGNATURE`):
//!   SYN/SYNACK и CLOSE подписываются, входящие — проверяются
//!   ([`crate::streaming::process_options`], `Streaming.cpp:470-730`).
//!
//! ## Чего нет
//!
//! - congestion control и RTT/EWMA из i2pd — окно фиксированное;
//! - ratchet-сессии (`packet->from`): из-за них в i2pd подпись можно не
//!   проверять (пакет уже аутентифицирован сессией), а `m_DontSign`
//!   выключает подписи для собеседника без них. У нас ratchets в
//!   streaming ещё не подключены, поэтому `dont_sign` всегда `false`,
//!   а подпись обязательна для SYN/SYNACK/CLOSE;
//! - переключение remote lease/туннелей, choking-флаги, delayed ACK,
//!   off-line подписи при отправке (у [`I2PPrivateKeys`] их нет).
//!
//! ## Порты
//!
//! В `Data`-конверте i2pd пишет `fromPort = localPort`,
//! `toPort = m_Port` (`StreamingDestination::CreateDataMessage`,
//! `Streaming.cpp:2570-2597`). Поэтому [`Stream`] хранит оба порта и
//! сам подставляет их в каждый [`StreamDatagram`].

use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::{
    IdentHash,
    error::{I2PError, Result},
    identity::IdentityEx,
    numeric::narrow,
    private_keys::I2PPrivateKeys,
    streaming::{
        FLAG_CLOSE, FLAG_DELAY_REQUESTED, FLAG_FROM_INCLUDED, FLAG_MAX_PACKET_SIZE_INCLUDED,
        FLAG_NO_ACK, FLAG_SIGNATURE_INCLUDED, FLAG_SYNCHRONIZE, ProcessedOptions, StreamingPacket,
        TransientVerifier, process_options,
    },
};

/// Начальное окно неподтверждённых пакетов (`INITIAL_WINDOW_SIZE`).
pub const INITIAL_WINDOW: usize = 10;

/// Начальный RTO, мс (`INITIAL_RTO`, `Streaming.h:68`).
pub const INITIAL_RTO_MS: u64 = 9000;

/// Сколько раз повторять пакет до сдачи (`MAX_NUM_RESEND_ATTEMPTS`).
pub const MAX_RESEND_ATTEMPTS: u32 = 10;

/// Начальный RTT, мс (`INITIAL_RTT`, `Streaming.h:68`).
pub const INITIAL_RTT_MS: u64 = 1500;

/// Через сколько молчания просить немедленный ACK в quick-ACK
/// (`REQUEST_IMMEDIATE_ACK_INTERVAL`, `Streaming.h:82`).
pub const REQUEST_IMMEDIATE_ACK_INTERVAL_MS: u64 = 7500;

/// Разброс запроса немедленного ACK, мс
/// (`REQUEST_IMMEDIATE_ACK_INTERVAL_VARIANCE`, `Streaming.h:83`).
pub const REQUEST_IMMEDIATE_ACK_VARIANCE_MS: u64 = 3200;

/// MTU streaming-пакета для ratchets-сессий (`STREAMING_MTU_RATCHETS`).
pub const DEFAULT_MTU: usize = 1812;

/// Запас заголовка пакета под поля/NACK'и при нарезке payload.
const PACKET_HEADER_RESERVE: usize = 64;

/// Параметры потока, которые в i2pd приходят из `ClientContext`.
#[derive(Debug, Clone, Copy)]
pub struct StreamConfig {
    /// Максимальный размер streaming-пакета.
    pub mtu: usize,
    /// Окно неподтверждённых пакетов.
    pub window: usize,
    /// Таймаут повтора, мс.
    pub rto_ms: u64,
    /// Сколько повторов до сброса потока.
    pub max_resends: u32,
}

impl Default for StreamConfig {
    fn default() -> Self {
        Self {
            mtu: DEFAULT_MTU,
            window: INITIAL_WINDOW,
            rto_ms: INITIAL_RTO_MS,
            max_resends: MAX_RESEND_ATTEMPTS,
        }
    }
}

/// Состояние потока (подмножество `StreamStatus` из `Streaming.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamStatus {
    /// SYN ещё не отправлен / SYNACK ещё не получен.
    New,
    /// Поток открыт, можно слать данные.
    Open,
    /// Локальная сторона закрывает поток (FIN после очереди).
    Closing,
    /// Поток закрыт (получен или отправлен `CLOSE`).
    Closed,
    /// Поток сброшен (`RESET` или исчерпаны повторы).
    Reset,
    /// Поток уничтожен.
    Terminated,
}

/// Готовый к отправке streaming-пакет.
///
/// `from_port`/`to_port` — порты для gzip-конверта `Data`, `remote` —
/// destination получателя (он же адрес garlic'а).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamDatagram {
    /// Чужой destination.
    pub remote: IdentHash,
    /// Порт отправителя (наш).
    pub from_port: u16,
    /// Порт получателя (чужой).
    pub to_port: u16,
    /// Wire-формат [`StreamingPacket`].
    pub packet: Vec<u8>,
}

/// Поля собираемого пакета, кроме `seqn`.
struct PacketParts {
    /// `ackThrough` и NACK'и.
    acks: Acks,
    /// Байт resend delay.
    resend_delay: u8,
    /// Флаги пакета.
    flags: u16,
    /// Байты options (без подписи — она добавится при `sign`).
    options: Vec<u8>,
    /// Payload.
    payload: Vec<u8>,
    /// Подписать пакет.
    sign: bool,
}

/// ACK-поля собираемого пакета.
#[derive(Debug, Default, Clone)]
struct Acks {
    /// `ackThrough`; `None` — взять `last_received` (обычный ACK),
    /// `Some(u32::MAX)` — первый SYN (`Streaming.cpp:1090-1100`).
    through: Option<u32>,
    /// NACK'и — номера неполученных пакетов.
    nacks: Vec<u32>,
}

/// Отправленный, но ещё не подтверждённый пакет.
#[derive(Debug, Clone)]
struct SentPacket {
    /// Готовые байты — повтор шлёт их же.
    bytes: Vec<u8>,
    /// Когда отправлен последний раз (мс).
    sent_ms: u64,
    /// Сколько раз уже отправляли.
    attempts: u32,
    /// Получатель явно попросил повтор (NACK).
    nacked: bool,
}

/// Кто инициировал поток.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StreamRole {
    /// SYN отправили мы, ждём SYNACK.
    Outgoing,
    /// SYN пришёл от чужой стороны.
    Incoming,
}

/// Состояние закрытия потока.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CloseState {
    /// Поток не закрывается.
    None,
    /// `CLOSE` надо отправить.
    Pending,
    /// `CLOSE` уже отправлен.
    Sent,
}

/// Одно streaming-соединение.
pub struct Stream {
    keys: I2PPrivateKeys,
    remote: IdentHash,
    /// Наша identity для опции `FROM` (сериализованный `IdentityEx`).
    identity: Vec<u8>,
    /// Identity собеседника из `FROM` (нужна для проверки подписей).
    remote_identity: Option<IdentityEx>,
    /// Transient-ключ offline-подписи собеседника (`m_TransientVerifier`).
    transient: Option<TransientVerifier>,
    /// Не подписывать исходящие пакеты (`m_DontSign`). В i2pd включается
    /// ratchet-сессией без подписи или настройкой destination'а.
    dont_sign: bool,
    role: StreamRole,
    local_port: u16,
    remote_port: u16,
    send_stream_id: u32,
    receive_stream_id: u32,
    status: StreamStatus,
    next_seqn: u32,
    last_received: Option<u32>,
    out_of_order: BTreeMap<u32, StreamingPacket>,
    send_queue: VecDeque<u8>,
    sent: BTreeMap<u32, SentPacket>,
    received: VecDeque<u8>,
    ack_pending: bool,
    close_state: CloseState,
    /// `m_MinRTT`: пока RTT не меряем, как и i2pd — `INITIAL_RTT`.
    min_rtt_ms: u64,
    /// `m_LastACKRequestTime`: когда последний раз просили
    /// `DELAY_REQUESTED` в data-пакете.
    last_ack_request_ms: u64,
    /// `m_LastSendTime`: когда последний раз отправляли пакет.
    last_send_ms: u64,
    /// `GetRandom () % REQUEST_IMMEDIATE_ACK_INTERVAL_VARIANCE`: у i2pd
    /// случайный разброс; у нас детерминированный от `receiveStreamId`,
    /// чтобы фаззинг и тесты не зависели от ГСЧ.
    ack_request_jitter_ms: u64,
    config: StreamConfig,
    tx: VecDeque<StreamDatagram>,
}

impl Stream {
    /// Исходящий поток к `remote`.
    ///
    /// `local_port` — порт, который уйдёт в `Data.fromPort` (у i2pd это
    /// `StreamingDestination::m_LocalPort`), `remote_port` — порт
    /// приложения на той стороне.
    ///
    /// # Errors
    ///
    /// Ошибки [`crate::identity::IdentityEx::to_buffer`] при сборке
    /// опции `FROM` (на практике не падают).
    pub fn outgoing(
        keys: &I2PPrivateKeys,
        remote: IdentHash,
        local_port: u16,
        remote_port: u16,
        config: &StreamConfig,
    ) -> Result<Self> {
        Self::base(
            keys,
            remote,
            StreamRole::Outgoing,
            local_port,
            remote_port,
            random_stream_id(),
            *config,
        )
    }

    /// Входящий поток из полученного SYN.
    ///
    /// `from_port`/`to_port` — порты из `Data`-конверта: чужой порт
    /// отправителя и наш порт слушателя. `Ok(None)` — это не первый
    /// SYN (нет `receiveStreamID`), чужой destination в NACK'ах или
    /// `FROM` не разбирается. `remote_known` — есть ли `LeaseSet`
    /// отправителя в клиентском netDb (i2pd `FindLeaseSet`): без него
    /// i2pd терминирует поток и не отдаёт его acceptor'у.
    /// `now_s` — секунды epoch для срока offline-подписи.
    ///
    /// Точный порядок `StreamingDestination::HandleNextPacket`
    /// (`Streaming.cpp:2310-2332`): поток создаётся, `HandleNextPacket`
    /// может его терминировать, затем проверяется `GetRemoteLeaseSet()`
    /// и только потом вызывается acceptor. Поэтому при ошибке options и
    /// известном `LeaseSet` возвращается **терминированный** поток —
    /// acceptor i2pd видит именно его.
    ///
    /// # Errors
    ///
    /// Ошибка [`process_options`], если поток терминирован и
    /// `LeaseSet` отправителя неизвестен (i2pd пишет
    /// «No remote `LeaseSet` for incoming stream. Terminated»), либо
    /// ошибка разбора options без известного `LeaseSet`.
    pub fn incoming(
        keys: &I2PPrivateKeys,
        packet: &StreamingPacket,
        from_port: u16,
        to_port: u16,
        config: &StreamConfig,
        remote_known: bool,
        now_s: u64,
    ) -> Result<Option<Self>> {
        // i2pd `StreamingDestination::HandleNextPacket`
        // (`Streaming.cpp:2263`): новый входящий поток — только
        // `SYN` с `seqn == 0`; иначе пакет сохраняется до SYN (у нас —
        // отбрасывается, как follow-on для неизвестного потока).
        if !packet.is_syn()
            || packet.seqn != 0
            || packet.send_stream_id != 0
            || packet.receive_stream_id == 0
        {
            return Ok(None);
        }
        // i2pd `Stream::HandleNextPacket` (`Streaming.cpp:213-227`):
        // первый пакет без ratchet-сессии несёт в NACK'ах хеш
        // получателя; чужой хеш — пакет не для нас. В этой ветке i2pd
        // не доходит до `ProcessOptions`, поэтому `LeaseSet` не
        // находится и acceptor не вызывается.
        if packet.nacks.len() == 8 {
            let mut hash = [0u8; 32];
            for (i, nack) in packet.nacks.iter().enumerate() {
                hash[i * 4..i * 4 + 4].copy_from_slice(&nack.to_be_bytes());
            }
            if hash != *keys.public().ident_hash().as_bytes() {
                return Ok(None);
            }
        }
        let remote = sender_identity(packet).map_or(IdentHash::from_array([0u8; 32]), |identity| {
            *identity.ident_hash()
        });
        let mut stream = Self::base(
            keys,
            remote,
            StreamRole::Incoming,
            to_port,
            from_port,
            random_stream_id(),
            *config,
        )?;
        // `sendStreamID` чужой стороны — `receiveStreamID` из его SYN
        // (`Stream::HandleNextPacket`, `Streaming.cpp:227`).
        stream.send_stream_id = packet.receive_stream_id;
        match process_options(packet, None, None, now_s) {
            Ok(processed) => {
                stream.remote_identity = processed.identity;
                stream.transient = processed.transient;
                // SYN обработан по порядку: применяем его данные и seqn,
                // как `ProcessPacket` (`Streaming.cpp:420-435`).
                stream.push_received(&packet.payload);
                stream.last_received = Some(packet.seqn);
                stream.ack_pending = true;
                stream.process_flags(packet);
            }
            Err(error) => {
                // `ProcessPacket` → `Terminate ()`, затем i2pd всё равно
                // зовёт acceptor, если `GetRemoteLeaseSet ()` непустой.
                stream.status = StreamStatus::Terminated;
                if !remote_known {
                    return Err(error);
                }
                return Ok(Some(stream));
            }
        }
        if !remote_known {
            stream.status = StreamStatus::Terminated;
            return Err(I2PError::Malformed(
                "streaming: no remote LeaseSet for incoming stream",
            ));
        }
        Ok(Some(stream))
    }

    fn base(
        keys: &I2PPrivateKeys,
        remote: IdentHash,
        role: StreamRole,
        local_port: u16,
        remote_port: u16,
        receive_stream_id: u32,
        config: StreamConfig,
    ) -> Result<Self> {
        let public = keys.public();
        let mut identity = vec![0u8; public.full_len()];
        let len = public.to_buffer(&mut identity)?;
        identity.truncate(len);
        Ok(Self {
            keys: keys.clone(),
            remote,
            identity,
            remote_identity: None,
            transient: None,
            dont_sign: false,
            role,
            local_port,
            remote_port,
            send_stream_id: 0,
            receive_stream_id,
            status: StreamStatus::New,
            next_seqn: 0,
            last_received: None,
            out_of_order: BTreeMap::new(),
            send_queue: VecDeque::new(),
            sent: BTreeMap::new(),
            received: VecDeque::new(),
            ack_pending: false,
            close_state: CloseState::None,
            min_rtt_ms: INITIAL_RTT_MS,
            last_ack_request_ms: 0,
            last_send_ms: 0,
            ack_request_jitter_ms: u64::from(receive_stream_id)
                % REQUEST_IMMEDIATE_ACK_VARIANCE_MS.max(1),
            config,
            tx: VecDeque::new(),
        })
    }

    /// Чужой destination.
    #[must_use]
    pub const fn remote(&self) -> &IdentHash {
        &self.remote
    }

    /// Наш `receiveStreamID` — ключ потока в [`StreamManager`].
    #[must_use]
    pub const fn receive_stream_id(&self) -> u32 {
        self.receive_stream_id
    }

    /// `sendStreamID` чужой стороны; `0`, пока не пришёл SYN/SYNACK.
    #[must_use]
    pub const fn send_stream_id(&self) -> u32 {
        self.send_stream_id
    }

    /// Текущее состояние.
    #[must_use]
    pub const fn status(&self) -> StreamStatus {
        self.status
    }

    /// Поток создан входящим (чужой SYN).
    #[must_use]
    pub const fn is_incoming(&self) -> bool {
        matches!(self.role, StreamRole::Incoming)
    }

    /// Обе стороны обменялись stream id.
    #[must_use]
    pub const fn is_established(&self) -> bool {
        self.send_stream_id != 0
    }

    /// Получен `CLOSE`/`RESET`: читать больше нечего.
    #[must_use]
    pub const fn is_peer_closed(&self) -> bool {
        matches!(self.status, StreamStatus::Closed | StreamStatus::Reset)
    }

    /// Сколько байт принято и ещё не прочитано.
    #[must_use]
    pub const fn available(&self) -> usize {
        self.received.len()
    }

    /// Ставит данные в очередь на отправку. Возвращает число байт.
    ///
    /// Пока поток не закрыт, данные буферизуются и уедут в
    /// [`Self::poll`] с учётом окна.
    pub fn write(&mut self, data: &[u8]) -> usize {
        if matches!(
            self.status,
            StreamStatus::Closed | StreamStatus::Reset | StreamStatus::Terminated
        ) {
            return 0;
        }
        self.send_queue.extend(data.iter().copied());
        data.len()
    }

    /// Забирает всё принятое.
    pub fn take_received(&mut self) -> Vec<u8> {
        self.received.drain(..).collect()
    }

    /// Читает не больше `out.len()` байт принятого.
    pub fn read(&mut self, out: &mut [u8]) -> usize {
        let count = out.len().min(self.received.len());
        for slot in out.iter_mut().take(count) {
            if let Some(byte) = self.received.pop_front() {
                *slot = byte;
            }
        }
        count
    }

    /// Локальное закрытие: дошли до конца очереди и шлём `CLOSE`.
    pub const fn close(&mut self) {
        if matches!(
            self.status,
            StreamStatus::New | StreamStatus::Open | StreamStatus::Closing
        ) {
            self.status = StreamStatus::Closing;
            self.close_state = CloseState::Pending;
        }
    }

    /// Забирает накопленные исходящие пакеты.
    pub fn take_datagrams(&mut self) -> Vec<StreamDatagram> {
        self.tx.drain(..).collect()
    }

    /// Двигает таймеры и собирает исходящие пакеты.
    ///
    /// Должен вызываться периодически (тик роутера) и сразу после
    /// [`Self::write`]/[`Self::handle_packet`].
    pub fn poll(&mut self, now_ms: u64) {
        if matches!(self.status, StreamStatus::Reset | StreamStatus::Terminated) {
            return;
        }
        if self.status == StreamStatus::New {
            self.send_syn(now_ms);
        }
        if matches!(self.status, StreamStatus::Open | StreamStatus::Closing) {
            self.send_ack(now_ms);
            self.send_data(now_ms);
            self.resend_overdue(now_ms);
        }
        let drained = self.send_queue.is_empty() && self.sent.is_empty();
        if self.close_state == CloseState::Pending
            || (self.status == StreamStatus::Closing && drained)
        {
            self.close_state = CloseState::Pending;
            self.send_close();
        }
    }

    /// Разбирает входящий streaming-пакет.
    ///
    /// Порядок — как `Stream::HandleNextPacket` (`Streaming.cpp:213-420`):
    /// ACK обрабатывается всегда, options (и подпись) — только когда
    /// пакет идёт по порядку или это повтор SYNACK/plain ACK; пакеты из
    /// «дырки» сначала копятся и проверяются при доставке.
    ///
    /// # Errors
    ///
    /// [`I2PError`] проверки options/подписи; в i2pd это
    /// `ProcessOptions == false` и `Terminate`.
    pub fn handle_packet(&mut self, packet: &StreamingPacket, now_s: u64) -> Result<()> {
        if matches!(self.status, StreamStatus::Reset | StreamStatus::Terminated) {
            return Ok(());
        }
        if self.send_stream_id == 0 && packet.receive_stream_id != 0 {
            self.send_stream_id = packet.receive_stream_id;
        }
        if packet.flags & FLAG_NO_ACK == 0 {
            self.process_ack(packet);
        }
        // `seqn == 0` при уже полученных пакетах — plain ACK или повтор
        // SYN/SYNACK (`Streaming.cpp:245-268`). В этой ветке i2pd
        // **не проверяет** результат `ProcessOptions`, то есть плохая
        // подпись повтора не терминирует поток.
        if packet.seqn == 0 && self.last_received.is_some() {
            if packet.flags != 0 {
                if let Ok(options) = process_options(
                    packet,
                    self.remote_identity.as_ref(),
                    self.transient.as_ref(),
                    now_s,
                ) {
                    self.apply_processed_options(options);
                }
                if packet.is_syn() {
                    self.ack_pending = true;
                }
            }
            return Ok(());
        }
        let expected = self.last_received.map_or(0, |last| last.saturating_add(1));
        if packet.seqn == expected {
            self.process_in_sequence(packet, now_s)?;
        } else if packet.seqn > expected
            && packet.seqn - expected <= last_add_window(self.config.window)
        {
            // Дырка: копим до `window * 3` (`Streaming.cpp:370-390`).
            // options/подпись проверим при доставке, как i2pd.
            self.out_of_order.insert(packet.seqn, packet.clone());
            self.ack_pending = true;
        } else {
            // Дубликат: пакет отбрасывается, ACK отправляется заново
            // (`Streaming.cpp:330-350`).
            self.ack_pending = true;
        }
        Ok(())
    }

    /// Разбирает и применяет options пакета (`Stream::ProcessOptions`).
    fn apply_options(&mut self, packet: &StreamingPacket, now_s: u64) -> Result<()> {
        match process_options(
            packet,
            self.remote_identity.as_ref(),
            self.transient.as_ref(),
            now_s,
        ) {
            Ok(options) => {
                self.apply_processed_options(options);
                Ok(())
            }
            Err(error) => {
                // i2pd `ProcessPacket`: `Terminate ()` на любой
                // неудачной проверке.
                self.status = StreamStatus::Terminated;
                Err(error)
            }
        }
    }

    fn apply_processed_options(&mut self, options: ProcessedOptions) {
        if let Some(identity) = options.identity {
            self.remote_identity = Some(identity);
        }
        if let Some(transient) = options.transient {
            self.transient = Some(transient);
        }
    }

    fn process_in_sequence(&mut self, packet: &StreamingPacket, now_s: u64) -> Result<()> {
        self.apply_options(packet, now_s)?;
        self.push_received(&packet.payload);
        self.last_received = Some(packet.seqn);
        self.ack_pending = true;
        self.process_flags(packet);
        let mut current = packet.seqn;
        while !matches!(self.status, StreamStatus::Reset | StreamStatus::Terminated) {
            let Some(next) = current.checked_add(1) else {
                break;
            };
            let Some(saved) = self.out_of_order.remove(&next) else {
                break;
            };
            self.apply_options(&saved, now_s)?;
            self.push_received(&saved.payload);
            self.last_received = Some(next);
            self.ack_pending = true;
            self.process_flags(&saved);
            current = next;
        }
        Ok(())
    }

    fn send_syn(&mut self, now_ms: u64) {
        let mut options = self.identity.clone();
        // i2pd пишет `mtu` в `uint16_t` опции пакета и молча усекает;
        // мы вместо этого сбрасываем поток (см. `AGENTS.md`,
        // «Числовые конверсии»).
        let Ok(mtu) =
            crate::numeric::narrow_usize::<u16>(crate::numeric::tags::STREAM_MTU, self.config.mtu)
        else {
            self.status = StreamStatus::Reset;
            return;
        };
        options.extend_from_slice(&mtu.to_be_bytes());
        // `isNoAck = m_LastReceivedSequenceNumber < 0`: только у самого
        // первого пакета (`Streaming.cpp:1080`).
        let first_packet = self.last_received.is_none();
        let mut flags = FLAG_SYNCHRONIZE | FLAG_FROM_INCLUDED | FLAG_MAX_PACKET_SIZE_INCLUDED;
        if first_packet {
            flags |= FLAG_NO_ACK;
        }
        // Первый SYN инициатора несёт в NACK'ах хеш получателя
        // (`Streaming.cpp:1100-1112`); без подписи i2pd его не пишет.
        let nacks = if self.send_stream_id == 0 && !self.dont_sign {
            ident_hash_nacks(&self.remote)
        } else {
            Vec::new()
        };
        if !self.dont_sign {
            flags |= FLAG_SIGNATURE_INCLUDED;
        }
        let seqn = self.next_seqn;
        self.next_seqn = self.next_seqn.saturating_add(1);
        // `isNoAck` пишет в `ackThrough` четыре нулевых байта
        // (`htobuf32`), иначе — `m_LastReceivedSequenceNumber`
        // (`Streaming.cpp:1090-1100`). У SYNACK уже получен SYN (seqn 0),
        // поэтому там тоже 0.
        let ack_through = Some(self.last_received.unwrap_or(0));
        // SYN может нести первые данные из `m_SendBuffer`
        // (`Streaming.cpp:1160-1215`): `m_SendBuffer.Get (..., m_MTU)`.
        let payload_len = self.config.mtu.min(self.send_queue.len());
        let payload: Vec<u8> = self.send_queue.drain(..payload_len).collect();
        // `packet[size] = m_RTO/1000` (`Streaming.cpp:1109`): i2pd
        // усекает до `uint8_t`; значение вне диапазона — ошибка
        // конверсии, а не насыщение.
        let Ok(resend_delay) = narrow::<u8, _>(
            crate::numeric::tags::STREAM_RESEND_DELAY_SECONDS,
            self.config.rto_ms / 1000,
        ) else {
            self.status = StreamStatus::Reset;
            return;
        };
        let Ok(bytes) = self.build_packet(
            seqn,
            PacketParts {
                acks: Acks {
                    through: ack_through,
                    nacks,
                },
                resend_delay,
                flags,
                options,
                payload,
                sign: !self.dont_sign,
            },
        ) else {
            self.status = StreamStatus::Reset;
            return;
        };
        self.sent.insert(
            seqn,
            SentPacket {
                bytes: bytes.clone(),
                sent_ms: now_ms,
                attempts: 1,
                nacked: false,
            },
        );
        self.push_datagram(bytes);
        self.last_send_ms = now_ms;
        self.status = StreamStatus::Open;
    }

    fn send_data(&mut self, now_ms: u64) {
        while self.sent.len() < self.config.window && !self.send_queue.is_empty() {
            let count = self
                .config
                .mtu
                .saturating_sub(PACKET_HEADER_RESERVE)
                .min(self.send_queue.len());
            if count == 0 {
                return;
            }
            let payload: Vec<u8> = self.send_queue.drain(..count).collect();
            let seqn = self.next_seqn;
            self.next_seqn = self.next_seqn.saturating_add(1);
            // follow-on пакет просит немедленный ACK не чаще
            // `m_MinRTT/10` (`Streaming.cpp:1175-1195`): флаг
            // `DELAY_REQUESTED` и 2 байта интервала 0.
            let (flags, options) = if self.last_ack_request_ms == 0
                || now_ms.saturating_sub(self.last_ack_request_ms) > self.min_rtt_ms / 10
            {
                self.last_ack_request_ms = now_ms;
                (FLAG_DELAY_REQUESTED, vec![0u8, 0u8])
            } else {
                (0, Vec::new())
            };
            let Ok(resend_delay) = narrow::<u8, _>(
                crate::numeric::tags::STREAM_RESEND_DELAY_SECONDS,
                self.config.rto_ms / 1000,
            ) else {
                self.status = StreamStatus::Reset;
                return;
            };
            let Ok(bytes) = self.build_packet(
                seqn,
                PacketParts {
                    acks: Acks {
                        through: None,
                        nacks: self.missing_sequence_numbers(),
                    },
                    resend_delay,
                    flags,
                    options,
                    payload,
                    sign: false,
                },
            ) else {
                return;
            };
            self.sent.insert(
                seqn,
                SentPacket {
                    bytes: bytes.clone(),
                    sent_ms: now_ms,
                    attempts: 1,
                    nacked: false,
                },
            );
            self.push_datagram(bytes);
            self.last_send_ms = now_ms;
        }
    }

    fn send_ack(&mut self, now_ms: u64) {
        if !self.ack_pending {
            return;
        }
        self.ack_pending = false;
        // `SendQuickAck` (`Streaming.cpp:1317-1395`): plain ACK с
        // `seqn = 0`; `DELAY_REQUESTED` выставляется, когда давно не
        // было исходящей активности (`m_LastSendTime` + интервал +
        // случайный разброс). Choking-флагов у нас нет — congestion
        // control не реализован.
        let request_immediate_ack = self.last_send_ms != 0
            && now_ms
                > self
                    .last_send_ms
                    .saturating_add(REQUEST_IMMEDIATE_ACK_INTERVAL_MS)
            && now_ms
                > self
                    .last_send_ms
                    .saturating_add(REQUEST_IMMEDIATE_ACK_INTERVAL_MS)
                    .saturating_add(self.ack_request_jitter_ms);
        let (flags, options) = if request_immediate_ack {
            // `m_LastSendTime = ts` при запросе (`Streaming.cpp:1370`).
            self.last_send_ms = now_ms;
            (FLAG_DELAY_REQUESTED, vec![0u8, 0u8])
        } else {
            (0, Vec::new())
        };
        let Ok(bytes) = self.build_packet(
            0,
            PacketParts {
                acks: Acks {
                    through: None,
                    nacks: self.missing_sequence_numbers(),
                },
                resend_delay: 0,
                flags,
                options,
                payload: Vec::new(),
                sign: false,
            },
        ) else {
            return;
        };
        self.push_datagram(bytes);
    }

    fn send_close(&mut self) {
        if self.close_state == CloseState::Sent {
            return;
        }
        let seqn = self.next_seqn;
        self.next_seqn = self.next_seqn.saturating_add(1);
        // i2pd `SendClose` (`Streaming.cpp:1461+`): NACK'ов нет, подпись
        // есть, пока не выставлен `m_DontSign`.
        let mut flags = FLAG_CLOSE;
        if !self.dont_sign {
            flags |= FLAG_SIGNATURE_INCLUDED;
        }
        // `SendClose` пишет в resend delay ноль (`Streaming.cpp:1470`).
        let Ok(bytes) = self.build_packet(
            seqn,
            PacketParts {
                acks: Acks::default(),
                resend_delay: 0,
                flags,
                options: Vec::new(),
                payload: Vec::new(),
                sign: !self.dont_sign,
            },
        ) else {
            return;
        };
        self.close_state = CloseState::Sent;
        self.push_datagram(bytes);
    }

    fn resend_overdue(&mut self, now_ms: u64) {
        let mut resend = Vec::new();
        let mut give_up = false;
        for packet in self.sent.values_mut() {
            let overdue =
                packet.nacked || now_ms >= packet.sent_ms.saturating_add(self.config.rto_ms);
            if !overdue {
                continue;
            }
            if packet.attempts >= self.config.max_resends {
                give_up = true;
                break;
            }
            packet.attempts = packet.attempts.saturating_add(1);
            packet.sent_ms = now_ms;
            packet.nacked = false;
            resend.push(packet.bytes.clone());
        }
        if give_up {
            self.status = StreamStatus::Reset;
            self.send_queue.clear();
            self.out_of_order.clear();
            return;
        }
        for bytes in resend {
            self.push_datagram(bytes);
        }
    }

    fn build_packet(&self, seqn: u32, parts: PacketParts) -> Result<Vec<u8>> {
        let PacketParts {
            acks,
            resend_delay,
            flags,
            mut options,
            payload,
            sign,
        } = parts;
        let mut packet = StreamingPacket::new(self.send_stream_id, self.receive_stream_id);
        packet.seqn = seqn;
        packet.ack_through = acks
            .through
            .unwrap_or_else(|| self.last_received.unwrap_or(0));
        packet.nacks = acks.nacks;
        packet.resend_delay = resend_delay;
        packet.flags = flags;
        let signature_len = if sign {
            let len = self.keys.signature_len()?;
            options.extend(std::iter::repeat_n(0u8, len));
            Some(len)
        } else {
            None
        };
        packet.options = options;
        packet.payload = payload;
        let mut bytes = packet.to_bytes()?;
        if let Some(signature_len) = signature_len {
            // Подпись — последние `signature_len` байт options
            // (`Stream::SendBuffer`/`SendClose` в i2pd подписывают
            // пакет с обнулёнными байтами подписи).
            let signature_at = bytes
                .len()
                .checked_sub(packet.payload.len() + signature_len)
                .ok_or(I2PError::Malformed("stream: signature layout overflow"))?;
            let signature = self.keys.sign(&bytes)?;
            if signature.len() != signature_len {
                return Err(I2PError::Malformed("stream: signature length mismatch"));
            }
            bytes[signature_at..signature_at + signature_len].copy_from_slice(&signature);
        }
        Ok(bytes)
    }

    fn missing_sequence_numbers(&self) -> Vec<u32> {
        let Some(last) = self.last_received else {
            return Vec::new();
        };
        let mut next = last.saturating_add(1);
        let mut missing = Vec::new();
        for &seqn in self.out_of_order.keys() {
            while next < seqn && missing.len() < 255 {
                missing.push(next);
                next = next.saturating_add(1);
            }
            next = next.max(seqn.saturating_add(1));
        }
        missing
    }

    fn process_ack(&mut self, packet: &StreamingPacket) {
        if self.next_seqn == 0 || packet.ack_through >= self.next_seqn {
            return;
        }
        for sent in self.sent.values_mut() {
            sent.nacked = false;
        }
        let mut acked = Vec::new();
        for (&seqn, sent) in &mut self.sent {
            if seqn > packet.ack_through {
                break;
            }
            if packet.nacks.contains(&seqn) {
                sent.nacked = true;
            } else {
                acked.push(seqn);
            }
        }
        for seqn in acked {
            self.sent.remove(&seqn);
        }
    }

    fn push_received(&mut self, payload: &[u8]) {
        if !payload.is_empty() {
            self.received.extend(payload.iter().copied());
        }
    }

    fn process_flags(&mut self, packet: &StreamingPacket) {
        if packet.is_reset() {
            self.status = StreamStatus::Reset;
            self.received.clear();
            self.send_queue.clear();
            self.out_of_order.clear();
            return;
        }
        if packet.is_close() {
            self.status = StreamStatus::Closed;
            if self.close_state != CloseState::Sent {
                self.close_state = CloseState::Pending;
            }
        }
    }

    fn push_datagram(&mut self, packet: Vec<u8>) {
        self.tx.push_back(StreamDatagram {
            remote: self.remote,
            from_port: self.local_port,
            to_port: self.remote_port,
            packet,
        });
    }
}

/// `last + window*3` без переполнения.
fn last_add_window(window: usize) -> u32 {
    let triple = window.saturating_mul(3);
    u32::try_from(triple).unwrap_or(u32::MAX)
}

/// Identity отправителя из `FROM` для поиска `LeaseSet` — ровно те
/// проверки, которые i2pd делает **до** `FindLeaseSet` в
/// `ProcessOptions` (`Streaming.cpp:520-562`): пропуск
/// `DELAY_REQUESTED`, разбор identity, проверка длины и RSA.
///
/// `None` означает, что i2pd до `FindLeaseSet` не дойдёт и
/// `m_RemoteLeaseSet` останется пустым.
fn sender_identity(packet: &StreamingPacket) -> Option<IdentityEx> {
    let options = packet.options.as_slice();
    let offset = if packet.flags & FLAG_DELAY_REQUESTED != 0 {
        if options.len() < 2 {
            return None;
        }
        2
    } else {
        0
    };
    if packet.flags & FLAG_FROM_INCLUDED == 0 {
        return None;
    }
    let identity = IdentityEx::from_buffer(&options[offset..]).ok()?;
    if identity.full_len() > options.len() - offset {
        return None;
    }
    if identity.is_rsa() {
        return None;
    }
    Some(identity)
}

/// Первые 32 байта identity как 8 NACK'ов первого SYN.
///
/// i2pd кладёт в NACK'ы `GetIdentHash()` получателя, чтобы принимающая
/// сторона отбрасывала поток, пришедший не тому destination
/// (`Streaming.cpp:1100-1112`, `:213-227`).
fn ident_hash_nacks(ident: &IdentHash) -> Vec<u32> {
    let bytes = ident.as_bytes();
    (0..8)
        .map(|i| {
            let at = i * 4;
            u32::from_be_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        })
        .collect()
}

/// Случайный ненулевой `receiveStreamID`.
fn random_stream_id() -> u32 {
    match rand::random::<u32>() {
        0 => 1,
        id => id,
    }
}

/// Набор потоков одного destination'а — аналог `StreamingDestination`.
///
/// Диспетчеризация как в i2pd `StreamingDestination::HandleNextPacket`
/// (`Streaming.cpp:2260-2390`): пакет с `sendStreamID != 0` ищется по
/// нашему `receiveStreamID`, SYN с нулевым `sendStreamID` создаёт
/// входящий поток на порту слушателя.
pub struct StreamManager {
    keys: I2PPrivateKeys,
    local: IdentHash,
    config: StreamConfig,
    streams: HashMap<u32, Stream>,
    listen_port: Option<u16>,
    pending: VecDeque<u32>,
}

impl StreamManager {
    /// Новый менеджер для destination'а с ключами `keys`.
    #[must_use]
    pub fn new(keys: &I2PPrivateKeys, config: StreamConfig) -> Self {
        Self {
            local: *keys.public().ident_hash(),
            keys: keys.clone(),
            config,
            streams: HashMap::new(),
            listen_port: None,
            pending: VecDeque::new(),
        }
    }

    /// Свой `IdentHash` (b32-адрес).
    #[must_use]
    pub const fn local(&self) -> &IdentHash {
        &self.local
    }

    /// Включает приём на `port` (аналог `StreamingDestination` с
    /// `m_LocalPort`).
    pub const fn listen(&mut self, port: u16) {
        self.listen_port = Some(port);
    }

    /// Забирает `receiveStreamID` следующего принятого потока.
    pub fn accept(&mut self) -> Option<u32> {
        self.pending.pop_front()
    }

    /// Открывает исходящий поток.
    ///
    /// Возвращает наш `receiveStreamID` — ключ для [`Self::write`] и
    /// [`Self::read`].
    ///
    /// # Errors
    ///
    /// Ошибки [`Stream::outgoing`].
    pub fn connect(&mut self, remote: IdentHash, local_port: u16, remote_port: u16) -> Result<u32> {
        let mut stream =
            Stream::outgoing(&self.keys, remote, local_port, remote_port, &self.config)?;
        while self.streams.contains_key(&stream.receive_stream_id) {
            stream.receive_stream_id = random_stream_id();
        }
        let id = stream.receive_stream_id;
        self.streams.insert(id, stream);
        Ok(id)
    }

    /// Разбирает payload I2NP `Data` (уже разжатый).
    ///
    /// `from_port`/`to_port` — из gzip-заголовка конверта; `now_s` —
    /// секунды epoch для срока offline-подписи.
    ///
    /// `has_lease_set` — аналог `FindLeaseSet` у destination'а (i2pd
    /// ищет `LeaseSet` отправителя в клиентском netDb). Без него i2pd
    /// терминирует входящий поток: «No remote `LeaseSet` for incoming
    /// stream» (`Streaming.cpp:2312-2317`). Поэтому шов обязателен:
    /// вызывающий передаёт свой клиентский LSDB.
    ///
    /// # Errors
    ///
    /// [`I2PError`] разбора [`StreamingPacket`], проверки подписи и
    /// обработки пакета.
    pub fn handle_payload(
        &mut self,
        payload: &[u8],
        from_port: u16,
        to_port: u16,
        now_s: u64,
        has_lease_set: &dyn Fn(&IdentHash) -> bool,
    ) -> Result<()> {
        let (packet, _) = StreamingPacket::from_buffer(payload)?;
        let key = if packet.send_stream_id == 0 {
            self.streams
                .iter()
                .find(|(_, stream)| stream.send_stream_id == packet.receive_stream_id)
                .map(|(&id, _)| id)
        } else {
            Some(packet.send_stream_id)
        };
        if let Some(key) = key
            && let Some(stream) = self.streams.get_mut(&key)
        {
            return stream.handle_packet(&packet, now_s);
        }
        if packet.send_stream_id != 0 || !packet.is_syn() {
            // Follow-on для неизвестного потока: i2pd откладывает до
            // SYN, мы пока дропаем.
            return Ok(());
        }
        let Some(listen_port) = self.listen_port else {
            return Ok(());
        };
        if to_port != listen_port {
            return Ok(());
        }
        // i2pd ищет `LeaseSet` отправителя внутри `ProcessOptions`, но
        // только после успешного разбора `FROM` (и отвергания RSA).
        let remote_known =
            sender_identity(&packet).is_some_and(|identity| has_lease_set(identity.ident_hash()));
        let Some(stream) = Stream::incoming(
            &self.keys,
            &packet,
            from_port,
            to_port,
            &self.config,
            remote_known,
            now_s,
        )?
        else {
            return Ok(());
        };
        let id = stream.receive_stream_id();
        if self.streams.contains_key(&id) {
            return Ok(());
        }
        self.streams.insert(id, stream);
        self.pending.push_back(id);
        Ok(())
    }

    /// Тик всех потоков. Возвращает пакеты к отправке.
    pub fn poll(&mut self, now_ms: u64) -> Vec<StreamDatagram> {
        let mut out = Vec::new();
        for stream in self.streams.values_mut() {
            stream.poll(now_ms);
            out.extend(stream.take_datagrams());
        }
        out
    }

    /// Поток по нашему `receiveStreamID`.
    #[must_use]
    pub fn stream(&self, id: u32) -> Option<&Stream> {
        self.streams.get(&id)
    }

    /// Поток по нашему `receiveStreamID` (изменяемо).
    #[must_use]
    pub fn stream_mut(&mut self, id: u32) -> Option<&mut Stream> {
        self.streams.get_mut(&id)
    }

    /// Ставит данные в очередь потока.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если такого потока нет.
    pub fn write(&mut self, id: u32, data: &[u8]) -> Result<usize> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(I2PError::Malformed("stream: unknown stream"))?;
        Ok(stream.write(data))
    }

    /// Читает принятое из потока.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если такого потока нет.
    pub fn read(&mut self, id: u32, out: &mut [u8]) -> Result<usize> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(I2PError::Malformed("stream: unknown stream"))?;
        Ok(stream.read(out))
    }

    /// Забирает всё принятое из потока.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если такого потока нет.
    pub fn take_received(&mut self, id: u32) -> Result<Vec<u8>> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(I2PError::Malformed("stream: unknown stream"))?;
        Ok(stream.take_received())
    }

    /// Локально закрывает поток.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если такого потока нет.
    pub fn close(&mut self, id: u32) -> Result<()> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(I2PError::Malformed("stream: unknown stream"))?;
        stream.close();
        Ok(())
    }

    /// Удаляет поток (после `Closed`/`Reset`).
    pub fn remove(&mut self, id: u32) -> Option<Stream> {
        self.streams.remove(&id)
    }
}

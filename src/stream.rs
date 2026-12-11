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
//!   `Streaming.cpp:1461+`).
//!
//! ## Чего нет
//!
//! - congestion control и RTT/EWMA из i2pd — окно фиксированное;
//! - подписи пакетов (`SIGNATURE_INCLUDED`): i2pd принимает поток без
//!   них и сам перестаёт подписывать (`Streaming.cpp:560-575`,
//!   `m_DontSign`); identity всё равно едет в `FROM`;
//! - переключение remote lease/туннелей, choking-флаги, delayed ACK.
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
        FLAG_CLOSE, FLAG_FROM_INCLUDED, FLAG_MAX_PACKET_SIZE_INCLUDED, FLAG_NO_ACK,
        FLAG_SYNCHRONIZE, StreamingPacket,
    },
};

/// Начальное окно неподтверждённых пакетов (`INITIAL_WINDOW_SIZE`).
pub const INITIAL_WINDOW: usize = 10;

/// Начальный RTO, мс (`INITIAL_RTO`, `Streaming.h:68`).
pub const INITIAL_RTO_MS: u64 = 9000;

/// Сколько раз повторять пакет до сдачи (`MAX_NUM_RESEND_ATTEMPTS`).
pub const MAX_RESEND_ATTEMPTS: u32 = 10;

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
    remote: IdentHash,
    identity: Vec<u8>,
    role: StreamRole,
    local_port: u16,
    remote_port: u16,
    send_stream_id: u32,
    receive_stream_id: u32,
    status: StreamStatus,
    next_seqn: u32,
    last_received: Option<u32>,
    out_of_order: BTreeMap<u32, Vec<u8>>,
    send_queue: VecDeque<u8>,
    sent: BTreeMap<u32, SentPacket>,
    received: VecDeque<u8>,
    ack_pending: bool,
    close_state: CloseState,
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
    /// SYN (нет `receiveStreamID`/`FROM` identity), поток создавать
    /// нельзя.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если `FROM`-опция не разбирается как
    /// `IdentityEx`.
    pub fn incoming(
        keys: &I2PPrivateKeys,
        packet: &StreamingPacket,
        from_port: u16,
        to_port: u16,
        config: &StreamConfig,
    ) -> Result<Option<Self>> {
        if !packet.is_syn() || packet.send_stream_id != 0 || packet.receive_stream_id == 0 {
            return Ok(None);
        }
        let Some(remote) = identity_from_options(packet)? else {
            return Ok(None);
        };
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
        // SYN пришёл с seqn 0; ответный SYN подтвердит его `ackThrough=0`.
        stream.last_received = Some(0);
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
            remote,
            identity,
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
        if self.status == StreamStatus::New {
            self.send_syn(now_ms);
        }
        if matches!(self.status, StreamStatus::Open | StreamStatus::Closing) {
            self.send_ack();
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
    /// # Errors
    ///
    /// [`I2PError`] от сборки ответных пакетов (размеры/опции).
    pub fn handle_packet(&mut self, packet: &StreamingPacket) -> Result<()> {
        if matches!(self.status, StreamStatus::Reset | StreamStatus::Terminated) {
            return Ok(());
        }
        if self.send_stream_id == 0 && packet.receive_stream_id != 0 {
            self.send_stream_id = packet.receive_stream_id;
        }
        if packet.flags & FLAG_NO_ACK == 0 {
            self.process_ack(packet);
        }
        self.track_sequence(packet);
        self.process_flags(packet);
        Ok(())
    }

    fn send_syn(&mut self, now_ms: u64) {
        let mut options = std::mem::take(&mut self.identity);
        // i2pd пишет `mtu` в `uint16_t` опции пакета и молча усекает;
        // мы вместо этого сбрасываем поток (см. `AGENTS.md`,
        // «Числовые конверсии»).
        let Ok(mtu) = crate::numeric::narrow_usize::<u16>("stream: mtu", self.config.mtu) else {
            self.status = StreamStatus::Reset;
            return;
        };
        options.extend_from_slice(&mtu.to_be_bytes());
        let flags = FLAG_SYNCHRONIZE | FLAG_FROM_INCLUDED | FLAG_MAX_PACKET_SIZE_INCLUDED;
        let seqn = self.next_seqn;
        self.next_seqn = self.next_seqn.saturating_add(1);
        let Ok(bytes) = self.build_packet(seqn, flags, options, Vec::new()) else {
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
            let Ok(bytes) = self.build_packet(seqn, 0, Vec::new(), payload) else {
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
        }
    }

    fn send_ack(&mut self) {
        if !self.ack_pending {
            return;
        }
        self.ack_pending = false;
        // Plain ACK: `seqn = 0`, payload пустой — i2pd отличает его по
        // нулевому seqn при уже полученных пакетах
        // (`Streaming.cpp:300-310`, `SendQuickAck`).
        let Ok(bytes) = self.build_packet(0, 0, Vec::new(), Vec::new()) else {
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
        let Ok(bytes) = self.build_packet(seqn, FLAG_CLOSE, Vec::new(), Vec::new()) else {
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

    fn build_packet(
        &self,
        seqn: u32,
        flags: u16,
        options: Vec<u8>,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>> {
        let mut packet = StreamingPacket::new(self.send_stream_id, self.receive_stream_id);
        packet.seqn = seqn;
        packet.ack_through = self.last_received.unwrap_or(0);
        packet.nacks = self.missing_sequence_numbers();
        packet.resend_delay =
            narrow::<u8, _>("stream: resend delay seconds", self.config.rto_ms / 1000)?.max(1);
        packet.flags = flags;
        packet.options = options;
        packet.payload = payload;
        packet.to_bytes()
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

    fn track_sequence(&mut self, packet: &StreamingPacket) {
        if packet.seqn == 0 {
            // SYN/SYNACK (первый пакет) или plain ACK.
            if self.last_received.is_none() && packet.is_syn() {
                self.last_received = Some(0);
                self.ack_pending = true;
            }
            return;
        }
        let Some(last) = self.last_received else {
            // Follow-on пакет без SYN: i2pd сохраняет его до SYN
            // (`Streaming.cpp:2350-2380`); у нас просто отбрасываем.
            return;
        };
        if packet.seqn == last.saturating_add(1) {
            self.deliver(packet.seqn, &packet.payload);
        } else if packet.seqn > last && packet.seqn - last <= last_add_window(self.config.window) {
            // Дырка: копим до `window * 3`, как `HandleNextPacket`
            // (`Streaming.cpp:370-390`).
            self.out_of_order
                .insert(packet.seqn, packet.payload.clone());
        }
        // И дубликат, и дырка требуют ACK (с NACK'ами у дырки).
        self.ack_pending = true;
    }

    fn deliver(&mut self, seqn: u32, payload: &[u8]) {
        self.push_received(payload);
        self.last_received = Some(seqn);
        let mut current = seqn;
        while let Some(next) = current.checked_add(1) {
            let Some(payload) = self.out_of_order.remove(&next) else {
                break;
            };
            self.push_received(&payload);
            self.last_received = Some(next);
            current = next;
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

/// Разбирает `FROM`-опцию SYN в `IdentHash`.
fn identity_from_options(packet: &StreamingPacket) -> Result<Option<IdentHash>> {
    if packet.flags & FLAG_FROM_INCLUDED == 0 {
        return Ok(None);
    }
    if packet.options.is_empty() {
        return Err(I2PError::Malformed("stream: FROM without options"));
    }
    let identity = IdentityEx::from_buffer(&packet.options)?;
    Ok(Some(*identity.ident_hash()))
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
    /// `from_port`/`to_port` — из gzip-заголовка конверта.
    ///
    /// # Errors
    ///
    /// [`I2PError`] разбора [`StreamingPacket`] и обработки пакета.
    pub fn handle_payload(&mut self, payload: &[u8], from_port: u16, to_port: u16) -> Result<()> {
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
            return stream.handle_packet(&packet);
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
        let Some(stream) = Stream::incoming(&self.keys, &packet, from_port, to_port, &self.config)?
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

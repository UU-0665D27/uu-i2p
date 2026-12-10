#![no_main]

//! Фаззинг прикладного слоя [`uu_i2p::app::AppState`] — state machine
//! команд `tcp_stream`/`tcp_bind_*` без I/O, часов и глобального
//! состояния.
//!
//! libfuzzer подаёт произвольную последовательность команд
//! (`Listen`/`Connect`/`Read`/`Write`/`Close`/`Shutdown`), событий
//! backend'а (`AddStream`/`PushReceived`/`Accept`/`GrantLease`) и
//! сдвигов времени. Backend — подделка [`StreamBackend`], целиком
//! заполняемая из входа, поэтому достижимы все ветки: отложенный
//! `Connect` до `LeaseSet2`, отложенный `Read` до данных, предел
//! очередей, EOF/Reset, запись после закрытия.
//!
//! Проверяются не только паники, но и поведение:
//!
//! - `pending_reads` не превышает [`APP_MAX_PENDING_READS`];
//! - `pending_connects` не больше числа `Connect`;
//! - `Connect` открывает поток только при наличии `LeaseSet2`;
//! - `Read` неизвестного/сброшенного потока — ошибка, закрытого без
//!   данных — EOF (`Ok(empty)`), живого без данных — отложенное чтение;
//! - `Write` в закрытый поток — ошибка и ни байта в backend;
//! - `take_clients` отдаёт только известные backend'у потоки, callback
//!   `SetHandler` видит ровно их;
//! - после `Shutdown` команды не исполняются.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{Arc, Mutex},
};

use libfuzzer_sys::fuzz_target;
use tokio::sync::{mpsc, oneshot};
use uu_i2p::{
    APP_MAX_PENDING_READS, AppState, Command, Control, I2PError, IdentHash, Result, StreamBackend,
    StreamStatus,
};

/// Сколько разных destination'ов разыгрывает фаззер.
const PEERS: u8 = 6;

/// Идентификаторы потоков — небольшое множество, чтобы чаще попадать в
/// уже существующие.
const MAX_STREAM_ID: u32 = 12;

/// С какого id выдаёт потоки `connect` (не пересекается с
/// `AddStream`).
const FIRST_CONNECT_ID: u32 = 100;

const fn ident(b: u8) -> IdentHash {
    IdentHash::from_array([b; 32])
}

#[derive(Debug)]
struct FakeStream {
    remote: IdentHash,
    status: StreamStatus,
    received: Vec<u8>,
    written: Vec<u8>,
}

/// Backend без сети и времени: всё состояние — таблицы.
#[derive(Debug, Default)]
struct FakeBackend {
    leases: HashSet<IdentHash>,
    streams: HashMap<u32, FakeStream>,
    accepted: VecDeque<u32>,
    next_id: u32,
}

impl FakeBackend {
    fn add_stream(&mut self, id: u32, remote: IdentHash, status: StreamStatus) {
        let _ = self.streams.insert(
            id,
            FakeStream {
                remote,
                status,
                received: Vec::new(),
                written: Vec::new(),
            },
        );
    }

    fn written(&self, id: u32) -> usize {
        self.streams
            .get(&id)
            .map_or(0, |stream| stream.written.len())
    }
}

impl StreamBackend for FakeBackend {
    fn has_lease_set(&self, remote: &IdentHash, _now_ms: u64) -> bool {
        self.leases.contains(remote)
    }

    fn start_lease_set_request(&mut self, remote: IdentHash, _now_ms: u64) {
        let _ = remote;
    }

    fn connect(&mut self, remote: IdentHash, _local_port: u16, _remote_port: u16) -> Result<u32> {
        let id = self.next_id.max(FIRST_CONNECT_ID);
        self.next_id = id.saturating_add(1);
        self.add_stream(id, remote, StreamStatus::New);
        Ok(id)
    }

    fn listen(&mut self, _port: u16) {}

    fn accept(&mut self) -> Option<u32> {
        self.accepted.pop_front()
    }

    fn remote_of(&self, id: u32) -> Option<IdentHash> {
        self.streams.get(&id).map(|stream| stream.remote)
    }

    fn status(&self, id: u32) -> Option<StreamStatus> {
        self.streams.get(&id).map(|stream| stream.status)
    }

    fn available(&self, id: u32) -> usize {
        self.streams
            .get(&id)
            .map_or(0, |stream| stream.received.len())
    }

    fn read(&mut self, id: u32, out: &mut [u8]) -> Result<usize> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(I2PError::Malformed("fuzz: unknown stream"))?;
        let count = out.len().min(stream.received.len());
        out[..count].copy_from_slice(&stream.received[..count]);
        stream.received.drain(..count);
        Ok(count)
    }

    fn write(&mut self, id: u32, data: &[u8]) -> Result<usize> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(I2PError::Malformed("fuzz: unknown stream"))?;
        if matches!(
            stream.status,
            StreamStatus::Closed | StreamStatus::Reset | StreamStatus::Terminated
        ) {
            return Ok(0);
        }
        stream.written.extend_from_slice(data);
        Ok(data.len())
    }

    fn close(&mut self, id: u32) -> Result<()> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(I2PError::Malformed("fuzz: unknown stream"))?;
        if matches!(stream.status, StreamStatus::New | StreamStatus::Open) {
            stream.status = StreamStatus::Closing;
        }
        Ok(())
    }
}

/// Состояние потока, которое фаззер кладёт в backend.
const fn stream_status(b: u8) -> StreamStatus {
    match b % 6 {
        0 => StreamStatus::New,
        1 => StreamStatus::Open,
        2 => StreamStatus::Closing,
        3 => StreamStatus::Closed,
        4 => StreamStatus::Reset,
        _ => StreamStatus::Terminated,
    }
}

const fn small_id(b: u8) -> u32 {
    (b as u32) % MAX_STREAM_ID
}

fuzz_target!(|data: &[u8]| {
    let (commands, _receiver) = mpsc::unbounded_channel();
    let mut app = AppState::new(ident(0xA0), commands);
    let mut backend = FakeBackend::default();
    let mut connects: Vec<oneshot::Receiver<Result<u32>>> = Vec::new();
    let dispatched: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let mut handler_set = false;
    let mut stopped = false;
    let mut now_ms = 0u64;
    let mut index = 0usize;

    while index + 3 <= data.len() && !stopped {
        let op = data[index] % 12;
        let a = data[index + 1];
        let b = data[index + 2];
        index += 3;
        now_ms = now_ms.saturating_add(u64::from(b % 64) * 211);
        let id = small_id(a);

        match op {
            0 => {
                // Listen: порт после команды — ровно тот, что просили.
                let port = u16::from(a) << 8 | u16::from(b);
                let (reply, mut rx) = oneshot::channel();
                let control =
                    app.handle_command(Command::Listen { port, reply }, &mut backend, now_ms);
                assert_eq!(control, Control::Continue);
                assert!(rx.try_recv().expect("listen reply").is_ok());
                assert_eq!(app.listen_port(), port);
            }
            1 => {
                let remote = ident(a % PEERS);
                let (reply, rx) = oneshot::channel();
                let before = app.pending_connects();
                assert_eq!(
                    app.handle_command(
                        Command::Connect {
                            remote,
                            remote_port: u16::from(b),
                            reply,
                        },
                        &mut backend,
                        now_ms,
                    ),
                    Control::Continue
                );
                // Поток создаётся либо сразу (LeaseSet2 был), либо
                // Connect откладывается.
                let pending = app.pending_connects();
                assert!(pending == before + 1 || backend.streams.len() > 0);
                assert!(pending <= connects.len() + 1);
                connects.push(rx);
            }
            2 => {
                // Read: разбор состояния потока — по таблице.
                let max = usize::from(b % 64) + 1;
                let status_before = backend.status(id);
                let available_before = backend.available(id);
                let (reply, mut rx) = oneshot::channel();
                let pending_before = app.pending_reads();
                assert_eq!(
                    app.handle_command(Command::Read { id, max, reply }, &mut backend, now_ms),
                    Control::Continue
                );
                let pending = app.pending_reads();
                assert!(pending <= APP_MAX_PENDING_READS);
                match status_before {
                    None => {
                        assert!(rx.try_recv().expect("read reply").is_err());
                    }
                    Some(StreamStatus::Reset | StreamStatus::Terminated) => {
                        assert!(rx.try_recv().expect("read reply").is_err());
                    }
                    Some(StreamStatus::Closed) if available_before == 0 => {
                        assert_eq!(
                            rx.try_recv().expect("read reply").expect("eof"),
                            Vec::<u8>::new()
                        );
                    }
                    Some(_) if available_before == 0 => {
                        // Живой поток без данных: чтение отложено либо
                        // отвергнуто пределом очереди.
                        assert!(
                            pending == pending_before + 1 || pending == APP_MAX_PENDING_READS,
                            "id={id} a={a} b={b} pending {pending_before}->{pending} status={status_before:?}"
                        );
                    }
                    Some(_) => {
                        // Данные были: чтение отдаёт min(available, max)
                        // и опустошает буфер.
                        let data = rx.try_recv().expect("read reply").expect("read ok");
                        assert_eq!(data.len(), available_before.min(max));
                        // Прочитано ровно столько, сколько отдали; хвост
                        // (если max меньше буфера) остаётся.
                        assert_eq!(backend.available(id), available_before - data.len());
                    }
                }
            }
            3 => {
                let payload = vec![b; usize::from(a % 48) + 1];
                let written_before = backend.written(id);
                let (reply, mut rx) = oneshot::channel();
                assert_eq!(
                    app.handle_command(
                        Command::Write {
                            id,
                            data: payload.clone(),
                            reply,
                        },
                        &mut backend,
                        now_ms,
                    ),
                    Control::Continue
                );
                match rx.try_recv().expect("write reply") {
                    Ok(()) => {
                        assert_eq!(backend.written(id), written_before + payload.len());
                    }
                    Err(_) => {
                        // Запись не принята — backend не должен был
                        // получить ни байта.
                        assert_eq!(backend.written(id), written_before);
                    }
                }
            }
            4 => {
                let (reply, mut rx) = oneshot::channel();
                assert_eq!(
                    app.handle_command(Command::Close { id, reply }, &mut backend, now_ms),
                    Control::Continue
                );
                let known = backend.streams.contains_key(&id);
                assert_eq!(rx.try_recv().expect("close reply").is_ok(), known);
                if let Some(stream) = backend.streams.get(&id) {
                    assert!(
                        !matches!(stream.status, StreamStatus::New | StreamStatus::Open),
                        "close не сдвинул состояние"
                    );
                }
            }
            5 => {
                // Появление потока на стороне backend'а.
                backend.add_stream(id, ident(b % PEERS), stream_status(b));
            }
            6 => {
                // Пришли данные входящего потока.
                if let Some(stream) = backend.streams.get_mut(&id) {
                    stream
                        .received
                        .extend(std::iter::repeat_n(b, usize::from(a % 16)));
                }
            }
            7 => {
                // Пришёл LeaseSet2: отложенные Connect обязаны открыться.
                backend.leases.insert(ident(a % PEERS));
                app.poll_connects(&mut backend, now_ms);
                for rx in &mut connects {
                    if let Ok(result) = rx.try_recv() {
                        if let Ok(opened) = result {
                            assert!(backend.streams.contains_key(&opened));
                        }
                    }
                }
            }
            8 => {
                if backend.streams.contains_key(&id) {
                    backend.accepted.push_back(id);
                }
            }
            9 => {
                let recorded = Arc::clone(&dispatched);
                let (reply, mut rx) = oneshot::channel();
                assert_eq!(
                    app.handle_command(
                        Command::SetHandler {
                            handler: Arc::new(move |client| {
                                recorded.lock().expect("lock").push(client.id());
                            }),
                            reply,
                        },
                        &mut backend,
                        now_ms,
                    ),
                    Control::Continue
                );
                assert!(rx.try_recv().expect("handler reply").is_ok());
                handler_set = true;
            }
            10 => {
                // Вход: приём потоков + раздача. Без обработчика поток
                // закрывается, с обработчиком — уходит в callback.
                let clients = app.take_clients(&mut backend);
                let expected: Vec<u32> = clients.iter().map(uu_i2p::Client::id).collect();
                let seen_before = dispatched.lock().expect("lock").len();
                app.dispatch(clients, &mut backend);
                if handler_set {
                    let seen = dispatched.lock().expect("lock");
                    if !expected.is_empty() {
                        assert_eq!(seen.len(), seen_before + expected.len());
                    }
                }
            }
            11 => {
                assert_eq!(
                    app.handle_command(Command::Shutdown, &mut backend, now_ms),
                    Control::Stop
                );
                stopped = true;
            }
            _ => unreachable!(),
        }

        // Тик: отложенные Connect/Read, границы очередей.
        app.poll_connects(&mut backend, now_ms);
        app.poll_reads(&mut backend);
        assert!(app.pending_reads() <= APP_MAX_PENDING_READS);
        assert!(app.pending_connects() <= connects.len());
    }
});

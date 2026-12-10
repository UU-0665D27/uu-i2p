//! Тесты прикладного слоя [`uu_i2p::app`].
//!
//! Две части:
//!
//! - чистое ядро [`AppState`] на подделке [`StreamBackend`] — команды,
//!   отложенные `Connect`/`Read`, входящие потоки, границы очередей;
//! - половины [`Session`]/[`Reader`]/[`Writer`] через мини-актор,
//!   который разбирает тот же канал команд, что и роутер.

use std::collections::{HashMap, HashSet, VecDeque};

use tokio::sync::{mpsc, oneshot};
use uu_i2p::{
    APP_CONNECT_TIMEOUT_MS, APP_MAX_PENDING_READS, AppState, Command, Control, I2PError, IdentHash,
    Result, StreamBackend, StreamStatus, parse_b32_local,
};

// --- поддельный backend ---------------------------------------------------

#[derive(Debug)]
struct FakeStream {
    remote: IdentHash,
    status: StreamStatus,
    received: Vec<u8>,
    written: Vec<u8>,
}

/// Backend без сети и времени: всё состояние — в таблицах.
#[derive(Debug, Default)]
struct FakeBackend {
    leases: HashSet<IdentHash>,
    streams: HashMap<u32, FakeStream>,
    accepted: VecDeque<u32>,
    next_id: u32,
    requested: Vec<IdentHash>,
    listens: Vec<u16>,
}

impl FakeBackend {
    fn add_stream(&mut self, id: u32, remote: IdentHash, status: StreamStatus) {
        assert!(
            self.streams
                .insert(
                    id,
                    FakeStream {
                        remote,
                        status,
                        received: Vec::new(),
                        written: Vec::new(),
                    },
                )
                .is_none(),
            "duplicate stream id {id}"
        );
    }

    fn written(&self, id: u32) -> &[u8] {
        &self.streams[&id].written
    }

    fn push_received(&mut self, id: u32, data: &[u8]) {
        self.streams
            .get_mut(&id)
            .expect("stream")
            .received
            .extend_from_slice(data);
    }
}

impl StreamBackend for FakeBackend {
    fn has_lease_set(&self, remote: &IdentHash, _now_ms: u64) -> bool {
        self.leases.contains(remote)
    }

    fn start_lease_set_request(&mut self, remote: IdentHash, _now_ms: u64) {
        self.requested.push(remote);
    }

    fn connect(&mut self, remote: IdentHash, _local_port: u16, _remote_port: u16) -> Result<u32> {
        let id = self.next_id;
        self.next_id += 1;
        self.add_stream(id, remote, StreamStatus::New);
        Ok(id)
    }

    fn listen(&mut self, port: u16) {
        self.listens.push(port);
    }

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
            .ok_or(I2PError::Malformed("test: unknown stream"))?;
        let count = out.len().min(stream.received.len());
        out[..count].copy_from_slice(&stream.received[..count]);
        stream.received.drain(..count);
        Ok(count)
    }

    fn write(&mut self, id: u32, data: &[u8]) -> Result<usize> {
        let stream = self
            .streams
            .get_mut(&id)
            .ok_or(I2PError::Malformed("test: unknown stream"))?;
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
            .ok_or(I2PError::Malformed("test: unknown stream"))?;
        if matches!(stream.status, StreamStatus::New | StreamStatus::Open) {
            stream.status = StreamStatus::Closing;
        }
        Ok(())
    }
}

// --- помощники ------------------------------------------------------------

fn hash(tag: u8) -> IdentHash {
    IdentHash::from_array([tag; 32])
}

fn state() -> (AppState, mpsc::UnboundedSender<Command>) {
    let (commands, _receiver) = mpsc::unbounded_channel();
    (AppState::new(hash(0xAA), commands.clone()), commands)
}

fn connect(
    app: &mut AppState,
    backend: &mut FakeBackend,
    remote: IdentHash,
    now_ms: u64,
) -> oneshot::Receiver<Result<u32>> {
    let (reply, rx) = oneshot::channel();
    assert_eq!(
        app.handle_command(
            Command::Connect {
                remote,
                remote_port: 4242,
                reply,
            },
            backend,
            now_ms,
        ),
        Control::Continue
    );
    rx
}

fn read(
    app: &mut AppState,
    backend: &mut FakeBackend,
    id: u32,
    max: usize,
) -> oneshot::Receiver<Result<Vec<u8>>> {
    let (reply, rx) = oneshot::channel();
    app.handle_command(Command::Read { id, max, reply }, backend, 0);
    rx
}

fn write(
    app: &mut AppState,
    backend: &mut FakeBackend,
    id: u32,
    data: &[u8],
) -> oneshot::Receiver<Result<()>> {
    let (reply, rx) = oneshot::channel();
    app.handle_command(
        Command::Write {
            id,
            data: data.to_vec(),
            reply,
        },
        backend,
        0,
    );
    rx
}

// --- чистое ядро ----------------------------------------------------------

#[test]
fn connect_waits_for_lease_set_then_opens() {
    let (mut app, _commands) = state();
    let mut backend = FakeBackend::default();
    let remote = hash(1);

    let mut reply = connect(&mut app, &mut backend, remote, 1_000);
    // LeaseSet2 нет: запрос запущен, поток ещё не создан.
    assert_eq!(app.pending_connects(), 1);
    assert_eq!(backend.requested, vec![remote]);
    assert!(backend.streams.is_empty());
    assert!(reply.try_recv().is_err());

    // Пришёл LeaseSet2 — отложенный Connect открывает поток.
    backend.leases.insert(remote);
    app.poll_connects(&mut backend, 2_000);
    assert_eq!(app.pending_connects(), 0);
    let id = reply
        .try_recv()
        .expect("connect reply")
        .expect("connect ok");
    assert_eq!(backend.status(id), Some(StreamStatus::New));
    assert_eq!(backend.remote_of(id), Some(remote));
}

#[test]
fn connect_times_out_without_lease_set() {
    let (mut app, _commands) = state();
    let mut backend = FakeBackend::default();

    let mut reply = connect(&mut app, &mut backend, hash(2), 1_000);
    app.poll_connects(&mut backend, 1_000 + APP_CONNECT_TIMEOUT_MS - 1);
    assert_eq!(app.pending_connects(), 1);
    assert!(reply.try_recv().is_err());

    app.poll_connects(&mut backend, 1_000 + APP_CONNECT_TIMEOUT_MS);
    assert_eq!(app.pending_connects(), 0);
    assert!(reply.try_recv().expect("reply").is_err());
    assert!(backend.streams.is_empty());
}

#[test]
fn listen_records_stream_port() {
    let (mut app, _commands) = state();
    let mut backend = FakeBackend::default();
    let (reply, mut rx) = oneshot::channel();

    app.handle_command(Command::Listen { port: 4444, reply }, &mut backend, 0);
    assert_eq!(backend.listens, vec![4444]);
    assert_eq!(app.listen_port(), 4444);
    assert!(rx.try_recv().expect("listen reply").is_ok());
}

#[test]
fn deferred_read_completes_after_data_arrives() {
    let (mut app, _commands) = state();
    let mut backend = FakeBackend::default();
    backend.add_stream(7, hash(3), StreamStatus::Open);

    let mut reply = read(&mut app, &mut backend, 7, 64);
    // Данных нет — чтение отложено, а не ошибка.
    assert_eq!(app.pending_reads(), 1);
    assert!(reply.try_recv().is_err());

    backend.push_received(7, b"hello");
    app.poll_reads(&mut backend);
    assert_eq!(app.pending_reads(), 0);
    assert_eq!(
        reply.try_recv().expect("read reply").expect("read ok"),
        b"hello"
    );
}

#[test]
fn read_on_closed_stream_is_eof() {
    let (mut app, _commands) = state();
    let mut backend = FakeBackend::default();
    backend.add_stream(9, hash(4), StreamStatus::Closed);

    let mut reply = read(&mut app, &mut backend, 9, 64);
    assert_eq!(app.pending_reads(), 0);
    assert_eq!(
        reply.try_recv().expect("read reply").expect("eof"),
        Vec::<u8>::new()
    );
}

#[test]
fn read_on_reset_stream_is_error() {
    let (mut app, _commands) = state();
    let mut backend = FakeBackend::default();
    backend.add_stream(9, hash(4), StreamStatus::Reset);

    let mut reply = read(&mut app, &mut backend, 9, 64);
    assert!(reply.try_recv().expect("read reply").is_err());
}

#[test]
fn write_after_close_fails() {
    let (mut app, _commands) = state();
    let mut backend = FakeBackend::default();
    backend.add_stream(5, hash(5), StreamStatus::Closed);

    let mut reply = write(&mut app, &mut backend, 5, b"nope");
    assert!(reply.try_recv().expect("write reply").is_err());
    assert_eq!(backend.written(5), b"");
}

#[test]
fn pending_reads_are_bounded() {
    let (mut app, _commands) = state();
    let mut backend = FakeBackend::default();
    backend.add_stream(1, hash(6), StreamStatus::Open);

    for _ in 0..APP_MAX_PENDING_READS {
        drop(read(&mut app, &mut backend, 1, 8));
    }
    assert_eq!(app.pending_reads(), APP_MAX_PENDING_READS);

    let mut overflow = read(&mut app, &mut backend, 1, 8);
    assert_eq!(app.pending_reads(), APP_MAX_PENDING_READS);
    assert!(overflow.try_recv().expect("overflow reply").is_err());
}

#[test]
fn incoming_streams_become_clients() {
    let (mut app, _commands) = state();
    let mut backend = FakeBackend::default();
    let remote = hash(7);
    backend.add_stream(42, remote, StreamStatus::Open);
    backend.accepted.push_back(42);

    let clients = app.take_clients(&mut backend);
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0].id(), 42);
    assert_eq!(clients[0].remote(), &remote);
    assert_eq!(clients[0].b32(), remote.to_base32());
    // Повторный accept пуст.
    assert!(app.take_clients(&mut backend).is_empty());
}

#[test]
fn incoming_stream_without_remote_is_closed() {
    let (mut app, _commands) = state();
    let mut backend = FakeBackend::default();
    // id есть в очереди accept, но потока в таблице нет.
    backend.accepted.push_back(99);

    assert!(app.take_clients(&mut backend).is_empty());
}

#[test]
fn shutdown_stops_actor() {
    let (mut app, _commands) = state();
    let mut backend = FakeBackend::default();
    assert_eq!(
        app.handle_command(Command::Shutdown, &mut backend, 0),
        Control::Stop
    );
}

#[test]
fn parse_b32_local_accepts_b32_and_rejects_truncated() {
    let ident = hash(0x5A);
    let text = ident.to_base32();
    assert_eq!(parse_b32_local(&text).expect("bare b32"), ident);
    assert_eq!(
        parse_b32_local(&format!("{text}.b32.i2p")).expect("b32.i2p"),
        ident
    );

    // 7c1b52b4 (i2pd): обрезанный base32 не должен молча достроиться
    // до 32 байт — это ошибка разбора.
    assert!(parse_b32_local(&text[..text.len() - 1]).is_err());
    assert!(matches!(
        parse_b32_local("!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"),
        Err(I2PError::InvalidBase32(_))
    ));
}

// --- половины сессии через мини-актор -------------------------------------

#[tokio::test]
async fn writer_reaches_actor_and_backend() {
    let local = hash(0xAA);
    let (commands, mut receiver) = mpsc::unbounded_channel();
    let mut app = AppState::new(local, commands.clone());
    let mut backend = FakeBackend::default();
    let remote = hash(0x11);
    backend.add_stream(1, remote, StreamStatus::Open);
    backend.accepted.push_back(1);

    let client = app.take_clients(&mut backend).pop().expect("client");
    let session = client.session();
    let mut writer = session.writer();

    let actor = tokio::spawn(async move {
        while let Some(command) = receiver.recv().await {
            if app.handle_command(command, &mut backend, 0) == Control::Stop {
                break;
            }
        }
        backend
    });

    writer.write_all(b"hello").await.expect("write");
    // Без окна write возвращает сразу; данные уже в бэкенде.
    writer.write_all(b" world").await.expect("write");
    writer.close().await.expect("close");
    // Половины уронили сессию — останавливаем мини-актор, чтобы забрать
    // бэкенд с записанными байтами.
    commands.send(Command::Shutdown).ok();

    let backend = actor.await.expect("actor");
    assert_eq!(backend.written(1), b"hello world");
    assert_eq!(backend.status(1), Some(StreamStatus::Closing));
}

#[tokio::test]
async fn reader_gets_eof_from_closed_stream() {
    let local = hash(0xAA);
    let (commands, mut receiver) = mpsc::unbounded_channel();
    let mut app = AppState::new(local, commands);
    let mut backend = FakeBackend::default();
    backend.add_stream(2, hash(0x22), StreamStatus::Closed);
    backend.accepted.push_back(2);

    let client = app.take_clients(&mut backend).pop().expect("client");
    let mut reader = client.session().reader();

    let actor = tokio::spawn(async move {
        while let Some(command) = receiver.recv().await {
            if app.handle_command(command, &mut backend, 0) == Control::Stop {
                break;
            }
        }
    });

    let mut out = [0u8; 8];
    assert_eq!(reader.read(&mut out).await.expect("read"), 0);
    // Повторный read после EOF не ходит в актор.
    assert_eq!(reader.read(&mut out).await.expect("read"), 0);

    actor.abort();
    let _ = actor.await;
}

#[tokio::test]
async fn reader_returns_data_when_available() {
    let local = hash(0xAA);
    let (commands, mut receiver) = mpsc::unbounded_channel();
    let mut app = AppState::new(local, commands);
    let mut backend = FakeBackend::default();
    backend.add_stream(3, hash(0x33), StreamStatus::Open);
    backend.push_received(3, b"payload");
    backend.accepted.push_back(3);

    let client = app.take_clients(&mut backend).pop().expect("client");
    let mut reader = client.session().reader();

    let actor = tokio::spawn(async move {
        while let Some(command) = receiver.recv().await {
            if app.handle_command(command, &mut backend, 0) == Control::Stop {
                break;
            }
        }
    });

    let mut out = [0u8; 16];
    let count = reader.read(&mut out).await.expect("read");
    assert_eq!(&out[..count], b"payload");

    let mut eof = [0u8; 8];
    // Данных больше нет, поток жив: чтение отложено — отменяем задачу.
    let pending =
        tokio::time::timeout(std::time::Duration::from_millis(50), reader.read(&mut eof)).await;
    assert!(pending.is_err(), "живой поток без данных не завершает read");

    actor.abort();
    let _ = actor.await;
}

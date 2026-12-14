//! Сокет-подобный async-API поверх [`Router`] — то, что просит `WANTS.txt`.
//!
//! ```text
//! let app = Router::new(...).serve(AppConfig::new(dest_keys))?;
//! let session = app.tcp_stream("xxx.b32.i2p").await?;
//! let mut reader = session.reader();
//! let mut writer = session.writer();
//!
//! let listener = app.tcp_bind_inapp(4242, |client| {
//!     let session = client.session();
//!     // reader()/writer() того же потока
//! }).await?;
//! ```
//!
//! Имена — по `WANTS.txt`: `tcp_stream`/`tcp_bind_inapp`/`tcp_bind_os`,
//! хотя внутри это I2P streaming, а не `std::net::TcpStream`.
//!
//! ## Устройство
//!
//! [`Router::serve`] забирает роутер в задачу-актор: она крутит тот же
//! цикл, что [`Router::run_until`], плюс обрабатывает команды
//! [`Command`]. [`RouterApp`] — это фасад: `tcp_stream`/`tcp_bind_*`
//! отправляют команду и ждут ответ по `oneshot`. Так состояние
//! (`RouterContext`) остаётся у одного владельца, а half'ы сессии можно
//! держать в любых задачах.
//!
//! Решения по командам принимает [`AppState`] поверх трейта
//! [`StreamBackend`]:
//!
//! - у [`RouterContext`] он делегирует в streaming-движок
//!   (`StreamManager`), destination-кэш `LeaseSet2` и пул туннелей;
//! - в тестах и фаззере — `tests/app.rs`/`fuzz/fuzz_targets/StreamApp.rs`
//!   подставляют свою реализацию, поэтому `AppState` не трогает ни
//!   сеть, ни часы, ни случайность.
//!
//! Ожидание данных — это отложенный [`PendingRead`]: актор пробует
//! прочитать сразу, а если байт нет, держит `oneshot` и повторяет после
//! каждого события транспорта и тика.
//!
//! Backpressure окна — как в i2pd: `Stream::Send` кладёт данные в
//! `m_SendBuffer` без ограничения, окно ограничивает только число
//! пакетов «в полёте» (`Streaming.cpp:1030-1060`; у нас
//! [`crate::stream::Stream`] — `send_queue` и `sent`/`config.window`).
//! Поэтому [`Writer::write`] возвращает длину сразу после постановки в очередь,
//! а не ждёт ACK.
//!
//! ## i2pd
//!
//! Ориентир — `StreamingDestination` (`Streaming.cpp:2226-2600`):
//! `m_LocalPort` — порт слушателя destination'а, он же `fromPort`
//! исходящих `Data`; входящий SYN с чужим `sendStreamID == 0` создаёт
//! поток и ждёт `Accept`. Отличия сознательные и API-уровневые: у нас
//! один destination на [`RouterApp`] (в i2pd — `ClientDestination` на
//! каждую клиентскую сессию), ключи destination'а приходят снаружи в
//! [`AppConfig`]: бинарник читает их из `destination.keys`
//! (`datadir/destination.keys`), библиотека их не создаёт.
//!

use std::{fmt, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
};
use tracing::{debug, info, warn};

use crate::{
    I2PError, IdentHash, Result, RouterContext, base32,
    private_keys::I2PPrivateKeys,
    router::Router,
    stream::{StreamConfig, StreamStatus},
    tunnel_pool::TunnelPoolConfig,
};

/// Сколько ждём `LeaseSet2` получателя, прежде чем отдать ошибку.
///
/// i2pd ждёт столько же на `LeaseSet`-запрос
/// (`MAX_LEASESET_REQUEST_TIMEOUT`, `Destination.h`).
pub const APP_CONNECT_TIMEOUT_MS: u64 = 60_000;

/// Сколько одновременно отложенных чтений держит актор.
pub const APP_MAX_PENDING_READS: usize = 256;

/// Порт по умолчанию для `fromPort` исходящих `Data`.
pub const APP_DEFAULT_PORT: u16 = 0;

/// Настройки [`Router::serve`].
#[derive(Clone, Debug)]
pub struct AppConfig {
    /// Ключи destination'а приложения (эфемерные или из файла).
    destination_keys: I2PPrivateKeys,
    /// Параметры streaming-движка.
    stream: StreamConfig,
    /// Параметры пула туннелей (нужны для публикации своего `LeaseSet2`
    /// и исходящих туннелей).
    tunnels: TunnelPoolConfig,
}

impl AppConfig {
    /// Конфиг с ключами destination'а и дефолтными туннелями
    /// (`TunnelPoolConfig::new(1, 1, 1, 1, 0, 0)`).
    #[must_use]
    pub fn new(destination_keys: I2PPrivateKeys) -> Self {
        Self {
            destination_keys,
            stream: StreamConfig::default(),
            tunnels: TunnelPoolConfig::new(1, 1, 1, 1, 0, 0),
        }
    }

    /// Подменяет параметры streaming-движка.
    #[must_use]
    pub const fn stream(mut self, stream: StreamConfig) -> Self {
        self.stream = stream;
        self
    }

    /// Подменяет параметры пула туннелей.
    #[must_use]
    pub fn tunnels(mut self, tunnels: TunnelPoolConfig) -> Self {
        self.tunnels = tunnels;
        self
    }

    /// Ключи destination'а.
    #[must_use]
    pub const fn destination_keys(&self) -> &I2PPrivateKeys {
        &self.destination_keys
    }

    /// Параметры streaming-движка.
    #[must_use]
    pub const fn stream_config(&self) -> StreamConfig {
        self.stream
    }

    /// Параметры пула туннелей.
    #[must_use]
    pub const fn tunnel_config(&self) -> &TunnelPoolConfig {
        &self.tunnels
    }
}

// --- команды актору -------------------------------------------------------

/// Команда фасада к актору роутера.
pub enum Command {
    /// Открыть поток к чужому destination'у.
    Connect {
        /// Чужой destination.
        remote: IdentHash,
        /// Порт приложения на той стороне.
        remote_port: u16,
        /// Наш `receiveStreamID`.
        reply: oneshot::Sender<Result<u32>>,
    },
    /// Включить нашу сторону на порту streaming-протокола.
    Listen {
        /// Порт.
        port: u16,
        /// Подтверждение.
        reply: oneshot::Sender<Result<()>>,
    },
    /// Зарегистрировать callback входящих соединений.
    SetHandler {
        /// Callback.
        handler: Arc<dyn Fn(Client) + Send + Sync>,
        /// Подтверждение.
        reply: oneshot::Sender<Result<()>>,
    },
    /// Форвардить входящие потоки в OS-сокет `host:port`.
    SetOsForward {
        /// Хост OS-слушателя.
        host: String,
        /// Порт OS-слушателя.
        port: u16,
        /// Подтверждение.
        reply: oneshot::Sender<Result<()>>,
    },
    /// Прочитать не больше `max` байт принятого.
    Read {
        /// Наш `receiveStreamID`.
        id: u32,
        /// Верхняя граница.
        max: usize,
        /// Байты (пустой — EOF/закрыт).
        reply: oneshot::Sender<Result<Vec<u8>>>,
    },
    /// Поставить байты в очередь потока.
    Write {
        /// Наш `receiveStreamID`.
        id: u32,
        /// Байты.
        data: Vec<u8>,
        /// Подтверждение.
        reply: oneshot::Sender<Result<()>>,
    },
    /// Локально закрыть поток.
    Close {
        /// Наш `receiveStreamID`.
        id: u32,
        /// Подтверждение.
        reply: oneshot::Sender<Result<()>>,
    },
    /// Остановить актор.
    Shutdown,
}

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Connect {
                remote,
                remote_port,
                ..
            } => f
                .debug_struct("Connect")
                .field("remote", remote)
                .field("remote_port", remote_port)
                .finish_non_exhaustive(),
            Self::Listen { port, .. } => f
                .debug_struct("Listen")
                .field("port", port)
                .finish_non_exhaustive(),
            Self::SetHandler { .. } => f.write_str("SetHandler"),
            Self::SetOsForward { host, port, .. } => f
                .debug_struct("SetOsForward")
                .field("host", host)
                .field("port", port)
                .finish_non_exhaustive(),
            Self::Read { id, max, .. } => f
                .debug_struct("Read")
                .field("id", id)
                .field("max", max)
                .finish_non_exhaustive(),
            Self::Write { id, data, .. } => f
                .debug_struct("Write")
                .field("id", id)
                .field("len", &data.len())
                .finish_non_exhaustive(),
            Self::Close { id, .. } => f
                .debug_struct("Close")
                .field("id", id)
                .finish_non_exhaustive(),
            Self::Shutdown => f.write_str("Shutdown"),
        }
    }
}

/// Продолжать ли цикл после команды.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Работаем дальше.
    Continue,
    /// Остановить актор.
    Stop,
}

// --- общее состояние фасада ----------------------------------------------

/// То, что нужно любой half'у сессии: свой b32 и канал команд.
pub(crate) struct AppInner {
    /// Наш destination.
    pub(crate) local: IdentHash,
    /// Канал команд актору.
    pub(crate) commands: mpsc::UnboundedSender<Command>,
}

impl AppInner {
    /// Отправляет команду; ошибка — актор уже остановлен.
    fn send(&self, command: Command) -> Result<()> {
        self.commands
            .send(command)
            .map_err(|_| I2PError::Malformed("app: цикл роутера остановлен"))
    }

    /// Ждёт ответ, не дольше [`APP_CONNECT_TIMEOUT_MS`].
    async fn wait_connect(reply: oneshot::Receiver<Result<u32>>) -> Result<u32> {
        match tokio::time::timeout(Duration::from_millis(APP_CONNECT_TIMEOUT_MS), reply).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(I2PError::Malformed("app: актор закрыл канал ответа")),
            Err(_) => Err(I2PError::Malformed("app: LeaseSet2 получателя не найден")),
        }
    }
}

// --- сессии и half'ы ------------------------------------------------------

/// Открытый streaming-поток: одна сторона соединения.
///
/// `reader()`/`writer()` — раздельные половины, как
/// `tokio::net::TcpStream::into_split`; сам [`Session`] их не блокирует.
pub struct Session {
    inner: Arc<AppInner>,
    id: u32,
    remote: IdentHash,
}

impl Session {
    /// Сессия поверх уже открытого потока.
    pub(crate) const fn new(inner: Arc<AppInner>, id: u32, remote: IdentHash) -> Self {
        Self { inner, id, remote }
    }

    /// Собственный b32 destination этой сессии (адрес слушателя).
    #[must_use]
    pub fn b32(&self) -> String {
        self.inner.local.to_base32()
    }

    /// b32 удалённой стороны.
    #[must_use]
    pub fn remote_b32(&self) -> String {
        self.remote.to_base32()
    }

    /// Наш `receiveStreamID` (ключ потока в движке).
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// Чужой destination.
    #[must_use]
    pub const fn remote(&self) -> &IdentHash {
        &self.remote
    }

    /// Половина на чтение.
    #[must_use]
    pub fn reader(&self) -> Reader {
        Reader {
            inner: Arc::clone(&self.inner),
            id: self.id,
            eof: false,
        }
    }

    /// Половина на запись.
    #[must_use]
    pub fn writer(&self) -> Writer {
        Writer {
            inner: Arc::clone(&self.inner),
            id: self.id,
            closed: false,
        }
    }

    /// Локально закрывает поток (FIN после очереди).
    ///
    /// # Errors
    ///
    /// Ошибки [`AppInner::send`].
    pub async fn close(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.inner.send(Command::Close { id: self.id, reply })?;
        rx.await
            .map_err(|_| I2PError::Malformed("app: актор закрыл канал ответа"))?
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("b32", &self.b32())
            .field("remote", &self.remote_b32())
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Половина сессии на чтение.
pub struct Reader {
    inner: Arc<AppInner>,
    id: u32,
    eof: bool,
}

impl Reader {
    /// Читает не больше `out.len()` байт.
    ///
    /// `0` — поток закрыт другой стороной. Ошибка [`I2PError::Malformed`]
    /// — поток сброшен (`RESET`) или актор остановлен.
    ///
    /// # Errors
    ///
    /// Ошибки [`AppInner::send`] и разбор состояния потока.
    pub async fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.eof || out.is_empty() {
            return Ok(0);
        }
        let (reply, rx) = oneshot::channel();
        self.inner.send(Command::Read {
            id: self.id,
            max: out.len(),
            reply,
        })?;
        let data = rx
            .await
            .map_err(|_| I2PError::Malformed("app: актор закрыл канал ответа"))??;
        if data.is_empty() {
            self.eof = true;
            return Ok(0);
        }
        let count = data.len().min(out.len());
        out[..count].copy_from_slice(&data[..count]);
        Ok(count)
    }

    /// Дочитывает поток до EOF.
    ///
    /// # Errors
    ///
    /// См. [`Self::read`].
    pub async fn read_to_end(&mut self, out: &mut Vec<u8>) -> Result<()> {
        let mut buf = [0u8; APP_READ_CHUNK];
        loop {
            let count = self.read(&mut buf).await?;
            if count == 0 {
                return Ok(());
            }
            out.extend_from_slice(&buf[..count]);
        }
    }
}

/// Размер буфера чтения половины.
const APP_READ_CHUNK: usize = 4096;

impl fmt::Debug for Reader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Reader")
            .field("id", &self.id)
            .field("eof", &self.eof)
            .finish_non_exhaustive()
    }
}

/// Половина сессии на запись.
pub struct Writer {
    inner: Arc<AppInner>,
    id: u32,
    closed: bool,
}

impl Writer {
    /// Ставит байты в очередь и возвращает их число.
    ///
    /// Пока окно переполнено, пакеты ждут в очереди потока — как
    /// `Stream::WriteBuffer` в i2pd (`Streaming.cpp:1228+`).
    ///
    /// # Errors
    ///
    /// Ошибки [`AppInner::send`].
    pub async fn write(&mut self, data: &[u8]) -> Result<usize> {
        if self.closed {
            return Err(I2PError::Malformed("app: поток закрыт на запись"));
        }
        if data.is_empty() {
            return Ok(0);
        }
        let (reply, rx) = oneshot::channel();
        self.inner.send(Command::Write {
            id: self.id,
            data: data.to_vec(),
            reply,
        })?;
        rx.await
            .map_err(|_| I2PError::Malformed("app: актор закрыл канал ответа"))??;
        Ok(data.len())
    }

    /// Пишет все байты.
    ///
    /// # Errors
    ///
    /// См. [`Self::write`].
    pub async fn write_all(&mut self, data: &[u8]) -> Result<()> {
        self.write(data).await.map(|_| ())
    }

    /// Локально закрывает поток (FIN после очереди).
    ///
    /// # Errors
    ///
    /// См. [`Session::close`].
    pub async fn close(&mut self) -> Result<()> {
        if self.closed {
            return Ok(());
        }
        let (reply, rx) = oneshot::channel();
        self.inner.send(Command::Close { id: self.id, reply })?;
        rx.await
            .map_err(|_| I2PError::Malformed("app: актор закрыл канал ответа"))??;
        self.closed = true;
        Ok(())
    }
}

impl fmt::Debug for Writer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writer")
            .field("id", &self.id)
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

/// Принятое входящее соединение — то, что видит callback
/// `tcp_bind_inapp`.
pub struct Client {
    inner: Arc<AppInner>,
    id: u32,
    remote: IdentHash,
}

impl Client {
    /// b32 удалённой стороны.
    #[must_use]
    pub fn b32(&self) -> String {
        self.remote.to_base32()
    }

    /// Поток этого клиента: reader/writer и наш b32.
    #[must_use]
    pub fn session(&self) -> Session {
        Session::new(Arc::clone(&self.inner), self.id, self.remote)
    }

    /// Чужой destination.
    #[must_use]
    pub const fn remote(&self) -> &IdentHash {
        &self.remote
    }

    /// Наш `receiveStreamID`.
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    /// Закрывает поток со своей стороны.
    ///
    /// # Errors
    ///
    /// См. [`Session::close`].
    pub async fn close(&self) -> Result<()> {
        self.session().close().await
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("b32", &self.b32())
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// Слушатель приложения: адрес, на который приходят соединения.
pub struct Listener {
    inner: Arc<AppInner>,
    port: u16,
}

impl Listener {
    /// Собственный b32 destination этого слушателя.
    #[must_use]
    pub fn b32(&self) -> String {
        self.inner.local.to_base32()
    }

    /// Порт streaming-протокола.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Debug for Listener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Listener")
            .field("b32", &self.b32())
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

// --- фасад ----------------------------------------------------------------

/// Роутер с сокет-подобным API ([`Router::serve`]).
pub struct RouterApp {
    inner: Arc<AppInner>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl RouterApp {
    /// Собственный b32 destination приложения.
    #[must_use]
    pub fn b32(&self) -> String {
        self.inner.local.to_base32()
    }

    /// Собственный `IdentHash` destination'а.
    #[must_use]
    pub fn local(&self) -> &IdentHash {
        &self.inner.local
    }

    /// Исходящее потоковое соединение по b32-адресу.
    ///
    /// Адрес принимается и как `xxxx.b32.i2p`, и как голый base32.
    ///
    /// # Errors
    ///
    /// [`I2PError::InvalidLength`]/[`I2PError::InvalidBase32`] на битом
    /// адресе и ошибки [`Self::tcp_stream_to`].
    pub async fn tcp_stream(&self, address: &str) -> Result<Session> {
        let remote = parse_b32_local(address)?;
        self.tcp_stream_to(remote, APP_DEFAULT_PORT).await
    }

    /// Исходящее соединение к `remote` на порт `remote_port`.
    ///
    /// Если `LeaseSet2` получателя ещё нет в клиентском кэше, запускается
    /// поиск (`LeaseSetDestination::RequestLeaseSet`); ответ ждём не
    /// дольше [`APP_CONNECT_TIMEOUT_MS`].
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`] — актор остановлен или получатель не
    /// найден; ошибки [`StreamManager::connect`].
    ///
    /// [`StreamManager::connect`]: crate::stream::StreamManager::connect
    pub async fn tcp_stream_to(&self, remote: IdentHash, remote_port: u16) -> Result<Session> {
        let (reply, rx) = oneshot::channel();
        self.inner.send(Command::Connect {
            remote,
            remote_port,
            reply,
        })?;
        let id = AppInner::wait_connect(rx).await?;
        debug!(remote = %remote.to_base32(), id, "app: поток открыт");
        Ok(Session::new(Arc::clone(&self.inner), id, remote))
    }

    /// Слушатель внутри приложения: входящий поток отдаётся в
    /// `on_accept` на той же задаче-акторе.
    ///
    /// `port` — порт streaming-протокола (в I2P он есть только у
    /// streaming-слоя, не у destination'а).
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если актор остановлен.
    pub async fn tcp_bind_inapp<F>(&self, port: u16, on_accept: F) -> Result<Listener>
    where
        F: Fn(Client) + Send + Sync + 'static,
    {
        self.listen(port).await?;
        let (reply, rx) = oneshot::channel();
        self.inner.send(Command::SetHandler {
            handler: Arc::new(on_accept),
            reply,
        })?;
        rx.await
            .map_err(|_| I2PError::Malformed("app: актор закрыл канал ответа"))??;
        debug!(port, b32 = %self.b32(), "app: слушатель в приложении");
        Ok(Listener {
            inner: Arc::clone(&self.inner),
            port,
        })
    }

    /// Слушатель «снаружи»: `port` — и порт streaming-протокола, и порт
    /// OS-слушателя на `host`.
    ///
    /// Так же устроен HTTP-прокси i2pd: destination слушает streaming-порт
    /// `4444` и перекладывает байты в `127.0.0.1:4444`.
    ///
    /// # Errors
    ///
    /// См. [`Self::tcp_bind_os_on`].
    pub async fn tcp_bind_os(&self, host: &str, port: u16) -> Result<Listener> {
        self.tcp_bind_os_on(host, port, port).await
    }

    /// Слушатель, у которого порты разные: `os_port` — OS-сокет,
    /// `stream_port` — streaming-протокол.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если актор остановлен.
    pub async fn tcp_bind_os_on(
        &self,
        host: &str,
        os_port: u16,
        stream_port: u16,
    ) -> Result<Listener> {
        self.listen(stream_port).await?;
        let (reply, rx) = oneshot::channel();
        self.inner.send(Command::SetOsForward {
            host: host.to_owned(),
            port: os_port,
            reply,
        })?;
        rx.await
            .map_err(|_| I2PError::Malformed("app: актор закрыл канал ответа"))??;
        debug!(host, os_port, stream_port, b32 = %self.b32(), "app: слушатель в OS-сокет");
        Ok(Listener {
            inner: Arc::clone(&self.inner),
            port: stream_port,
        })
    }

    async fn listen(&self, port: u16) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.inner.send(Command::Listen { port, reply })?;
        rx.await
            .map_err(|_| I2PError::Malformed("app: актор закрыл канал ответа"))?
    }

    /// Останавливает актор и ждёт его завершения.
    pub async fn shutdown(mut self) {
        let _ = self.inner.commands.send(Command::Shutdown);
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl fmt::Debug for RouterApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RouterApp")
            .field("b32", &self.b32())
            .finish_non_exhaustive()
    }
}

impl Router {
    /// Превращает роутер в [`RouterApp`]: включает свой destination,
    /// streaming и пул туннелей, затем уводит роутер в задачу-актор.
    ///
    /// i2pd: `ClientDestination` с `StreamingDestination`
    /// (`Destination.cpp:1279-1313`) плюс пул туннелей, без которого
    /// `LeaseSet2` не публикуется и исходящие `Data` не уходят.
    ///
    /// # Errors
    ///
    /// Ошибки [`RouterContext::enable_local_destination`] и
    /// [`RouterContext::enable_streaming`].
    ///
    /// # Panics
    ///
    /// Вне tokio-runtime (`tokio::spawn` внутри).
    pub fn serve(mut self, config: &AppConfig) -> Result<RouterApp> {
        let keys = config.destination_keys().clone();
        let stream_config = config.stream_config();
        let tunnel_config = config.tunnel_config().clone();
        self.context_mut().enable_local_destination(keys.clone())?;
        self.context_mut().enable_streaming(stream_config)?;
        self.context_mut().enable_tunnel_pool(tunnel_config);

        let local = *keys.public().ident_hash();
        let (commands, receiver) = mpsc::unbounded_channel();
        let app = AppState::new(local, commands);
        let inner = Arc::clone(app.inner());
        let task = tokio::spawn(async move {
            if let Err(error) = self
                .run_with_app(app, receiver, std::future::pending())
                .await
            {
                warn!(%error, "app: цикл роутера остановлен с ошибкой");
            }
        });
        info!(b32 = %local.to_base32(), "app: роутер отдан приложению");
        Ok(RouterApp {
            inner,
            task: Some(task),
        })
    }
}

impl Drop for RouterApp {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            let _ = self.inner.commands.send(Command::Shutdown);
            task.abort();
        }
    }
}

// --- чистое ядро ----------------------------------------------------------

/// То, что [`AppState`] нужно от streaming-движка.
///
/// Трейт существует ради тестируемости и фаззинга: у
/// [`RouterContext`] это делегирование в `StreamManager`/`Lsdb`, в
/// тестах — подделка, заполняемая из входа libfuzzer'а.
pub trait StreamBackend {
    /// Есть ли `LeaseSet2` получателя в клиентском кэше.
    fn has_lease_set(&self, remote: &IdentHash, now_ms: u64) -> bool;
    /// Запустить поиск `LeaseSet2`.
    fn start_lease_set_request(&mut self, remote: IdentHash, now_ms: u64);
    /// Открыть поток; возвращает наш `receiveStreamID`.
    ///
    /// # Errors
    ///
    /// Ошибки сборки первого пакета (`Stream::outgoing`).
    fn connect(&mut self, remote: IdentHash, local_port: u16, remote_port: u16) -> Result<u32>;
    /// Включить приём на порту.
    fn listen(&mut self, port: u16);
    /// Наш `receiveStreamID` следующего входящего потока.
    fn accept(&mut self) -> Option<u32>;
    /// Чужой destination потока.
    fn remote_of(&self, id: u32) -> Option<IdentHash>;
    /// Состояние потока.
    fn status(&self, id: u32) -> Option<StreamStatus>;
    /// Сколько байт принято и не прочитано.
    fn available(&self, id: u32) -> usize;
    /// Читает не больше `out.len()`.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если потока нет.
    fn read(&mut self, id: u32, out: &mut [u8]) -> Result<usize>;
    /// Ставит байты в очередь.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если потока нет.
    fn write(&mut self, id: u32, data: &[u8]) -> Result<usize>;
    /// Локально закрывает поток.
    ///
    /// # Errors
    ///
    /// [`I2PError::Malformed`], если потока нет.
    fn close(&mut self, id: u32) -> Result<()>;
}

impl StreamBackend for RouterContext {
    fn has_lease_set(&self, remote: &IdentHash, now_ms: u64) -> bool {
        self.remote_lease_sets().get(remote, now_ms).is_some()
    }

    fn start_lease_set_request(&mut self, remote: IdentHash, now_ms: u64) {
        let _ = self.request_lease_set(remote, now_ms);
    }

    fn connect(&mut self, remote: IdentHash, local_port: u16, remote_port: u16) -> Result<u32> {
        self.stream_connect(&remote, local_port, remote_port)
    }

    fn listen(&mut self, port: u16) {
        let _ = self.stream_listen(port);
    }

    fn accept(&mut self) -> Option<u32> {
        self.stream_accept()
    }

    fn remote_of(&self, id: u32) -> Option<IdentHash> {
        self.stream_manager()
            .and_then(|manager| manager.stream(id))
            .map(|stream| *stream.remote())
    }

    fn status(&self, id: u32) -> Option<StreamStatus> {
        self.stream_status(id)
    }

    fn available(&self, id: u32) -> usize {
        self.stream_available(id).unwrap_or(0)
    }

    fn read(&mut self, id: u32, out: &mut [u8]) -> Result<usize> {
        self.stream_read(id, out)
    }

    fn write(&mut self, id: u32, data: &[u8]) -> Result<usize> {
        self.stream_write(id, data)
    }

    fn close(&mut self, id: u32) -> Result<()> {
        self.stream_close(id)
    }
}

/// Отложенный `Connect`: ждёт `LeaseSet2` получателя.
struct PendingConnect {
    remote: IdentHash,
    remote_port: u16,
    deadline_ms: u64,
    reply: oneshot::Sender<Result<u32>>,
}

/// Отложенное чтение: байт пока нет, но поток ещё жив.
struct PendingRead {
    id: u32,
    max: usize,
    reply: oneshot::Sender<Result<Vec<u8>>>,
}

/// Решения фасада без I/O: команды, отложенные `Connect`/`Read`,
/// входящие потоки.
///
/// Это шов для тестов и фаззинга: [`Self::new`] не требует ни tokio, ни
/// сети, а [`StreamBackend`] подставляется снаружи. Роутер держит
/// [`AppState`] внутри цикла ([`crate::app::RouterApp`]).
pub struct AppState {
    inner: Arc<AppInner>,
    pending_connects: Vec<PendingConnect>,
    pending_reads: Vec<PendingRead>,
    listen_port: u16,
    handler: Option<Arc<dyn Fn(Client) + Send + Sync>>,
    os_forward: Option<(String, u16)>,
}

impl AppState {
    /// Пустое состояние для destination'а `local`.
    ///
    /// `commands` — тот же канал, из которого актор читает команды;
    /// [`Session`]/[`Reader`]/[`Writer`] шлют в него через
    /// [`AppInner`].
    #[must_use]
    pub fn new(local: IdentHash, commands: mpsc::UnboundedSender<Command>) -> Self {
        Self {
            inner: Arc::new(AppInner { local, commands }),
            pending_connects: Vec::new(),
            pending_reads: Vec::new(),
            listen_port: APP_DEFAULT_PORT,
            handler: None,
            os_forward: None,
        }
    }

    /// Свой destination слоя.
    #[must_use]
    pub fn local(&self) -> &IdentHash {
        &self.inner.local
    }

    /// Порт streaming-протокола, включённый [`Command::Listen`].
    #[must_use]
    pub const fn listen_port(&self) -> u16 {
        self.listen_port
    }

    /// Сколько `Connect` ждут `LeaseSet2`.
    #[must_use]
    pub const fn pending_connects(&self) -> usize {
        self.pending_connects.len()
    }

    /// Сколько `Read` ждут данных.
    #[must_use]
    pub const fn pending_reads(&self) -> usize {
        self.pending_reads.len()
    }

    /// Внутренняя склейка (b32 и канал команд) — нужна [`RouterApp`].
    pub(crate) const fn inner(&self) -> &Arc<AppInner> {
        &self.inner
    }

    /// Обрабатывает команду.
    pub fn handle_command<B>(&mut self, command: Command, backend: &mut B, now_ms: u64) -> Control
    where
        B: StreamBackend + ?Sized,
    {
        match command {
            Command::Connect {
                remote,
                remote_port,
                reply,
            } => self.start_connect(backend, remote, remote_port, reply, now_ms),
            Command::Listen { port, reply } => {
                backend.listen(port);
                self.listen_port = port;
                let _ = reply.send(Ok(()));
            }
            Command::SetHandler { handler, reply } => {
                self.handler = Some(handler);
                let _ = reply.send(Ok(()));
            }
            Command::SetOsForward { host, port, reply } => {
                self.os_forward = Some((host, port));
                let _ = reply.send(Ok(()));
            }
            Command::Read { id, max, reply } => {
                if max == 0 {
                    // Нулевое чтение неотличимо от EOF в ответе, поэтому
                    // это ошибка вызывающего (`Reader` её не шлёт).
                    let _ = reply.send(Err(I2PError::Malformed("app: нулевое чтение")));
                } else if let Some(data) = Self::try_read(backend, id, max) {
                    let _ = reply.send(data);
                } else if self.pending_reads.len() >= APP_MAX_PENDING_READS {
                    let _ = reply.send(Err(I2PError::Malformed(
                        "app: слишком много отложенных чтений",
                    )));
                } else {
                    self.pending_reads.push(PendingRead { id, max, reply });
                }
            }
            Command::Write { id, data, reply } => {
                // i2pd `Stream::Write` возвращает 0, если поток уже не
                // `Open`; для приложения это ошибка записи.
                let result = backend.write(id, &data).and_then(|written| {
                    if written == 0 {
                        Err(I2PError::Malformed("app: поток закрыт на запись"))
                    } else {
                        Ok(())
                    }
                });
                let _ = reply.send(result);
            }
            Command::Close { id, reply } => {
                let result = backend.close(id);
                let _ = reply.send(result);
            }
            Command::Shutdown => return Control::Stop,
        }
        Control::Continue
    }

    /// Начинает `Connect`: сразу, если LS уже в кэше, иначе — отложенно.
    fn start_connect<B>(
        &mut self,
        backend: &mut B,
        remote: IdentHash,
        remote_port: u16,
        reply: oneshot::Sender<Result<u32>>,
        now_ms: u64,
    ) where
        B: StreamBackend + ?Sized,
    {
        if backend.has_lease_set(&remote, now_ms) {
            let _ = reply.send(backend.connect(remote, self.listen_port, remote_port));
            return;
        }
        backend.start_lease_set_request(remote, now_ms);
        self.pending_connects.push(PendingConnect {
            remote,
            remote_port,
            deadline_ms: now_ms.saturating_add(APP_CONNECT_TIMEOUT_MS),
            reply,
        });
    }

    /// Пробует выдать отложенные `Connect`, у которых появился LS.
    pub fn poll_connects<B>(&mut self, backend: &mut B, now_ms: u64)
    where
        B: StreamBackend + ?Sized,
    {
        let mut index = 0;
        while index < self.pending_connects.len() {
            let pending = &self.pending_connects[index];
            let ready = backend.has_lease_set(&pending.remote, now_ms);
            let expired = now_ms >= pending.deadline_ms;
            if !ready && !expired {
                index += 1;
                continue;
            }
            let pending = self.pending_connects.swap_remove(index);
            let result = if ready {
                backend.connect(pending.remote, self.listen_port, pending.remote_port)
            } else {
                Err(I2PError::Malformed("app: LeaseSet2 получателя не найден"))
            };
            let _ = pending.reply.send(result);
        }
    }

    /// Пробует выдать отложенные `Read`.
    pub fn poll_reads<B>(&mut self, backend: &mut B)
    where
        B: StreamBackend + ?Sized,
    {
        let mut index = 0;
        while index < self.pending_reads.len() {
            let pending = &self.pending_reads[index];
            let Some(result) = Self::try_read(backend, pending.id, pending.max) else {
                index += 1;
                continue;
            };
            let pending = self.pending_reads.swap_remove(index);
            let _ = pending.reply.send(result);
        }
    }

    /// Пытается прочитать поток; `None` — байт ещё нет, поток жив.
    fn try_read<B>(backend: &mut B, id: u32, max: usize) -> Option<Result<Vec<u8>>>
    where
        B: StreamBackend + ?Sized,
    {
        match backend.status(id) {
            None => Some(Err(I2PError::Malformed("app: неизвестный поток"))),
            Some(StreamStatus::Reset | StreamStatus::Terminated) => {
                Some(Err(I2PError::Malformed("app: поток сброшен")))
            }
            Some(StreamStatus::Closed) if backend.available(id) == 0 => Some(Ok(Vec::new())),
            Some(_) => {
                let available = backend.available(id);
                if available == 0 {
                    return None;
                }
                let count = available.min(max.max(1));
                let mut buffer = vec![0u8; count];
                Some(backend.read(id, &mut buffer).map(|read| {
                    buffer.truncate(read);
                    buffer
                }))
            }
        }
    }

    /// Забирает входящие потоки и собирает для них [`Client`]ы.
    pub fn take_clients<B>(&mut self, backend: &mut B) -> Vec<Client>
    where
        B: StreamBackend + ?Sized,
    {
        let mut clients = Vec::new();
        while let Some(id) = backend.accept() {
            let Some(remote) = backend.remote_of(id) else {
                let _ = backend.close(id);
                continue;
            };
            clients.push(Client {
                inner: Arc::clone(&self.inner),
                id,
                remote,
            });
        }
        clients
    }

    /// Раздаёт входящие соединения: в callback приложения или в
    /// OS-сокет. Без обработчика поток закрывается.
    pub fn dispatch<B>(&mut self, clients: Vec<Client>, backend: &mut B)
    where
        B: StreamBackend + ?Sized,
    {
        for client in clients {
            if let Some((host, port)) = self.os_forward.clone() {
                spawn_os_forward(client, host, port);
            } else if let Some(handler) = self.handler.clone() {
                handler(client);
            } else {
                let _ = backend.close(client.id);
            }
        }
    }
}

/// Поднимает форвардинг принятого I2P-потока в OS-сокет.
///
/// Две независимые задачи (I2P → сокет и сокет → I2P), как пара
/// `copier`-ов в i2pd; закрытие любой стороны завершает форвардинг.
fn spawn_os_forward(client: Client, host: String, port: u16) {
    tokio::spawn(async move {
        let socket = match tokio::net::TcpStream::connect((host.as_str(), port)).await {
            Ok(socket) => socket,
            Err(error) => {
                warn!(%error, host, port, "app: OS-сокет недоступен, поток закрыт");
                let _ = client.close().await;
                return;
            }
        };
        let session = client.session();
        let mut reader = session.reader();
        let mut writer = session.writer();
        let (mut socket_rx, mut socket_tx) = socket.into_split();

        let to_socket = tokio::spawn(async move {
            let mut buffer = vec![0u8; APP_READ_CHUNK];
            loop {
                match reader.read(&mut buffer).await {
                    Ok(0) => break,
                    Ok(count) => {
                        if socket_tx.write_all(&buffer[..count]).await.is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        debug!(%error, "app: чтение из I2P-потока прервано");
                        break;
                    }
                }
            }
            let _ = socket_tx.shutdown().await;
        });
        let from_socket = tokio::spawn(async move {
            let mut buffer = vec![0u8; APP_READ_CHUNK];
            loop {
                match socket_rx.read(&mut buffer).await {
                    Ok(0) => break,
                    Ok(count) => {
                        if writer.write_all(&buffer[..count]).await.is_err() {
                            break;
                        }
                    }
                    Err(error) => {
                        debug!(%error, "app: чтение из OS-сокета прервано");
                        break;
                    }
                }
            }
            let _ = writer.close().await;
        });
        let _ = to_socket.await;
        let _ = from_socket.await;
        debug!(remote = %client.b32(), "app: форвардинг завершён");
    });
}

// --- адреса ---------------------------------------------------------------

/// `b32.i2p`-адрес (или голый base32) → `IdentHash`.
///
/// # Errors
///
/// [`I2PError::InvalidLength`], если после декодирования не 32 байта;
/// [`I2PError::InvalidBase32`] на недопустимом символе.
pub fn parse_b32_local(address: &str) -> Result<IdentHash> {
    let trimmed = address.trim();
    let address = trimmed
        .strip_suffix(".b32.i2p")
        .or_else(|| trimmed.strip_suffix(".i2p"))
        .unwrap_or(trimmed);
    let hash = base32::decode_to::<32>(address)?;
    Ok(IdentHash::from_array(hash))
}

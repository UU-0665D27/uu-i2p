//! Основной бинарник uu-i2p: роутер + destination приложения.
//!
//! Запуск: `cargo run --bin common -- [--conf PATH] [--datadir DIR]
//! [--set key=value]...`
//!
//! Без `--conf` читается `src/bin/common/i2pd.conf` (относительно
//! текущего каталога); если файла нет — работают дефолты [`conf`],
//! совпадающие с i2pd. Секции `[ssu2]`/`[ntcp2]` включают транспорты;
//! из `datadir` читаются ключи (`router.keys`, `ntcp2.keys`,
//! `ssu2.keys`, см. [`keys`]) и netDb (`netDb/r*/routerInfo-*.dat`,
//! см. [`uu_i2p::NetDbStore`]).
//!
//! Сборка повторяет `i2pd` (`daemon/Daemon.cpp`,
//! `RouterContext::Load`): идентичность из `router.keys`, ключи
//! транспортов из `datadir`, сокеты по `address4`/`address6` и портам
//! `[ssu2]`/`[ntcp2]`, раздельные static-ключи SSU2 и NTCP2 (как
//! `m_SSU2Keys`/`m_NTCP2Keys`), один [`BanList`] на оба транспорта
//! (`Transports::m_BanList`). Дальше [`Router::serve`] включает
//! destination/streaming и уводит роутер в задачу; бинарник ждёт
//! Ctrl-C.
//!
//! ## Ограничения текущей итерации
//!
//! - ключи destination'а эфемерные: `b32` меняется после перезапуска;
//! - `router.info` не переиспользуется: caps/floodfill берутся из
//!   конфигурации, а не из прошлого запуска;
//! - `reseed.proxy` и `meshnets.yggdrasil` не поддержаны (конфиг
//!   отвергает непустые значения);
//! - постквантовые версии транспортов не поддерживаются.

mod conf;
mod keys;

use std::{
    error::Error as StdError,
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use clap::Parser;
use tokio::net::{TcpListener, UdpSocket};
use tracing::{info, warn};
use tracing_subscriber::{EnvFilter, fmt};

use uu_i2p::{
    AppConfig, BanList, I2PPrivateKeys, I2PX25519Keys, NetDbStore, Ntcp2Local, Ntcp2Transport,
    Router, RouterApp, RouterConfig, RouterContext, Ssu2Local, Ssu2Pool, TunnelPoolConfig,
    reseed::{self, HttpsReseedSource},
    router::SystemClock,
};

/// Корень ошибок бинарника: всё, что умеет `Display`.
type BoxError = Box<dyn StdError + Send + Sync>;

/// Конфиг по умолчанию — рядом с исходниками бинарника.
const DEFAULT_CONF: &str = "src/bin/common/i2pd.conf";

/// Свой `RouterInfo` в `datadir` (`ROUTER_INFO`, `RouterContext.h:30`).
const ROUTER_INFO: &str = "router.info";

#[derive(Debug, Parser)]
#[command(
    name = "uu-i2p",
    version,
    about = "Роутер uu-i2p (переписывание i2pd на Rust)",
    long_about = "Читает i2pd-совместимый i2pd.conf, поднимает SSU2/NTCP2 и \
                  запускает роутер с destination'ом приложения."
)]
struct Cli {
    /// Путь к i2pd.conf (по умолчанию `src/bin/common/i2pd.conf`).
    #[arg(long, value_name = "PATH")]
    conf: Option<PathBuf>,

    /// Каталог данных; перекрывает `datadir` из i2pd.conf.
    #[arg(long, value_name = "DIR")]
    datadir: Option<PathBuf>,

    /// Перекрыть опцию i2pd.conf, например `--set ssu2.port=12345`.
    #[arg(long = "set", value_name = "KEY=VALUE", value_parser = parse_set)]
    set: Vec<(String, String)>,
}

/// `key=value` для `--set`.
fn parse_set(raw: &str) -> Result<(String, String), String> {
    let (key, value) = raw
        .split_once('=')
        .ok_or_else(|| format!("ожидается key=value, получено {raw:?}"))?;
    let key = key.trim();
    if key.is_empty() {
        return Err(format!("пустой ключ в {raw:?}"));
    }
    Ok((key.to_owned(), value.trim().to_owned()))
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("common: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), BoxError> {
    let config = load_config(&cli)?;
    init_logging(&config)?;

    let datadir = conf::expand_tilde(&config.datadir, std::env::var("HOME").ok().as_deref())?;
    fs::create_dir_all(&datadir)?;
    info!(
        datadir = %datadir.display(),
        net_id = config.net_id,
        ipv4 = config.ipv4,
        ipv6 = config.ipv6,
        floodfill = config.floodfill,
        reserved_range = config.reserved_range,
        "common: конфигурация загружена"
    );

    let app = start_router(&config, &datadir).await?;
    info!(b32 = %app.b32(), "common: роутер готов, Ctrl-C — остановка");

    tokio::signal::ctrl_c().await?;
    info!("common: получен Ctrl-C, останавливаюсь");
    app.shutdown().await;
    Ok(())
}

/// Читает `i2pd.conf`, накладывает CLI и проверяет значения.
fn load_config(cli: &Cli) -> Result<conf::Config, BoxError> {
    let mut overrides = cli.set.clone();
    if let Some(datadir) = &cli.datadir {
        overrides.push(("datadir".to_owned(), datadir.to_string_lossy().into_owned()));
    }

    let path = cli
        .conf
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONF));
    let text = match fs::read_to_string(&path) {
        Ok(text) => Some(text),
        // Без явного `--conf` отсутствие файла — не ошибка: работают
        // дефолты. Явно указанный файл обязан читаться.
        Err(error) if error.kind() == ErrorKind::NotFound && cli.conf.is_none() => None,
        Err(error) => return Err(format!("{}: {error}", path.display()).into()),
    };

    let settings = conf::Settings::load(text.as_deref().unwrap_or_default(), &overrides)?;
    Ok(settings.resolve()?)
}

/// Инициализирует `tracing` по `log`/`logfile`/`loglevel`.
///
/// `RUST_LOG`, если задан, перекрывает `loglevel` — удобно для
/// отладки, как в примерах.
fn init_logging(config: &conf::Config) -> Result<(), BoxError> {
    let filter = std::env::var("RUST_LOG").map_or_else(
        |_| EnvFilter::new(config.log_level.filter()),
        EnvFilter::new,
    );
    let builder = fmt().with_env_filter(filter).with_target(true);
    match (config.log, &config.logfile) {
        (conf::LogTarget::File, Some(path)) => {
            let file = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
            builder.with_writer(Mutex::new(file)).init();
        }
        (conf::LogTarget::File, None) => {
            return Err("i2pd.conf: log = file требует непустой logfile".into());
        }
        (conf::LogTarget::Stdout, _) => builder.init(),
    }
    Ok(())
}

/// Поднимает сокеты, собирает конфиг роутера и отдаёт его приложению.
async fn start_router(config: &conf::Config, datadir: &Path) -> Result<RouterApp, BoxError> {
    let router_keys = keys::load_or_create_router(datadir)?;
    let ntcp2_keys = keys::load_or_create_ntcp2(datadir)?;
    let ssu2_keys = if config.ssu2.enabled {
        Some(keys::load_or_create_ssu2(datadir)?)
    } else {
        None
    };

    let ssu2_socket = if config.ssu2.enabled {
        let socket = UdpSocket::bind(config.bind_addr(config.ssu2)).await?;
        info!(addr = %socket.local_addr()?, "common: SSU2 слушает UDP");
        Some(socket)
    } else {
        None
    };
    let ntcp2_listener = if config.ntcp2.enabled {
        let listener = TcpListener::bind(config.bind_addr(config.ntcp2)).await?;
        info!(addr = %listener.local_addr()?, "common: NTCP2 слушает TCP");
        Some(listener)
    } else {
        None
    };

    let static_keys = I2PX25519Keys::from_private(ntcp2_keys.private(), Some(ntcp2_keys.public()));
    let mut builder = RouterConfig::builder()
        .keys(router_keys.clone())
        .ntcp2_keys(static_keys, ntcp2_keys.iv())
        .net_id(config.net_id)
        .floodfill(config.floodfill)
        .allow_reserved_advertise(config.allow_reserved_advertise());
    if let (Some(socket), Some(ssu2)) = (&ssu2_socket, &ssu2_keys) {
        let addr = socket.local_addr()?;
        // Раздельные пары, как `m_NTCP2Keys`/`m_SSU2Keys` в i2pd.
        builder = builder.ssu2_keys(
            I2PX25519Keys::from_private(ssu2.private(), Some(ssu2.public())),
            ssu2.intro(),
        );
        builder = match config.advertise(config.ssu2) {
            Some(ip) => builder.listen_ssu2_published(addr, ip),
            None => builder.listen_ssu2_unpublished(addr),
        };
    }
    if let Some(listener) = &ntcp2_listener {
        let addr = listener.local_addr()?;
        builder = match config.advertise(config.ntcp2) {
            Some(ip) => builder.listen_published(addr, ip),
            None => builder.listen_unpublished(addr),
        };
    }
    let router_config = builder.build()?;

    let mut context = RouterContext::new(router_config)?;
    let own = *context.own_ident_hash();
    let own_ri = context.own_ri().to_buffer()?;
    info!(ident = %own.to_base64(), "common: собран RouterInfo");
    save_router_info(datadir, &own_ri);
    let netdb_store = load_netdb(&mut context, datadir, i32::from(config.net_id));
    reseed_if_needed(&mut context, config, datadir).await?;

    // `Tunnels::ManageTunnels` (`Tunnel.cpp:990-1003`): exploratory-пул
    // с размерами `exploratory.*` (разброс 0). Его сборка — первые
    // исходящие соединения роутера: хопы выбираются из netDb.
    let mut exploratory = TunnelPoolConfig::new(
        config.exploratory.inbound_hops,
        config.exploratory.outbound_hops,
        config.exploratory.inbound_count,
        config.exploratory.outbound_count,
        0,
        0,
    );
    exploratory.set_exploratory(true);
    context.enable_tunnel_pool(exploratory);

    let mut router = Router::new(context);

    // Один список банов на SSU2 и NTCP2, как `Transports::m_BanList`.
    let ban = Arc::new(BanList::new());
    if let Some(socket) = ssu2_socket {
        let local =
            Ssu2Local::from_router_config(router.context().config(), uu_i2p::timestamp::now_ms())?
                .with_private_keys(router_keys);
        router.attach(Arc::new(Ssu2Pool::with_socket_and_ban(
            socket,
            local,
            Arc::clone(&ban),
        )?))?;
    }
    if let Some(listener) = ntcp2_listener {
        let local = Ntcp2Local::from_config(router.context().config(), own_ri)?;
        let transport = Arc::new(Ntcp2Transport::with_local_and_ban(local, ban));
        transport.listen(listener)?;
        router.attach(transport)?;
    }

    // Ключи destination'а пока эфемерные: b32 меняется после
    // перезапуска. `// TODO(destination-keys)`: файл в `datadir`, как
    // `*.dat` у i2pd-клиентов.
    warn!("common: ключи destination'а эфемерные, b32 изменится после перезапуска");
    let destination_keys = I2PPrivateKeys::generate_default()?;
    let router = router.with_netdb_store(netdb_store, config.netdb_interval);
    Ok(router.serve(&AppConfig::new(destination_keys))?)
}

/// Пишет собранный `RouterInfo` в `datadir/router.info`.
///
/// `RouterContext::UpdateRouterInfo` (`RouterContext.cpp:262-295`)
/// сохраняет RI в `datadir/router.info` после каждой сборки. Ошибка
/// записи не фатальна: роутер работает и без файла.
fn save_router_info(datadir: &Path, own_ri: &[u8]) {
    let path = datadir.join(ROUTER_INFO);
    match fs::write(&path, own_ri) {
        Ok(()) => info!(path = %path.display(), "common: router.info сохранён"),
        Err(error) => warn!(path = %path.display(), %error, "common: router.info не сохранён"),
    }
}

/// Делает reseed, если netDb пуст/мал или не с кем соединиться
/// (`NetDb::Start`, `NetDb.cpp:69-75`).
///
/// Условия i2pd: RI меньше `reseed.threshold` **или** флудфиллов меньше
/// [`reseed::NETDB_MIN_FLOODFILLS`], либо нет ни одного пригодного
/// роутера (`!GetRandomRouter (own, false, false, false)`).
async fn reseed_if_needed(
    context: &mut RouterContext,
    config: &conf::Config,
    datadir: &Path,
) -> Result<(), BoxError> {
    let own = *context.own_ident_hash();
    let routers = context.netdb().len();
    let floodfills = context.netdb().floodfills().count();
    let has_usable_peer = context.netdb().iter().any(|(ident, ri)| {
        *ident != own && context.netdb().is_reachable(ri) && ri.has_valid_addresses()
    });
    if !reseed::needs_reseed(&config.reseed, routers, floodfills, has_usable_peer) {
        info!(
            routers,
            floodfills, "common: netDb достаточен, reseed не нужен"
        );
        return Ok(());
    }
    info!(
        routers,
        floodfills,
        threshold = config.reseed.threshold,
        verify = config.reseed.verify,
        "common: нужен reseed"
    );
    let certificates = if config.reseed.verify {
        // `fs::GetCertsDir()/reseed` — у нас `datadir/certificates/reseed`.
        let dir = datadir.join("certificates/reseed");
        match reseed::load_certificates(&dir) {
            Ok(keys) => keys,
            Err(error) => {
                warn!(dir = %dir.display(), %error, "common: сертификаты reseed не загружены");
                reseed::ReseedCertificates::default()
            }
        }
    } else {
        reseed::ReseedCertificates::default()
    };
    let source = HttpsReseedSource::new();
    let report = reseed::bootstrap(
        &config.reseed,
        &certificates,
        &source,
        context,
        &SystemClock,
    )
    .await;
    info!(
        added = report.added,
        files = report.files,
        cleared = report.cleared,
        "common: reseed завершён"
    );
    if report.added == 0 {
        warn!("common: reseed не добавил ни одного RI");
    }
    Ok(())
}

/// Загружает netDb с диска до запуска транспортов (`NetDb::Load`,
/// `NetDb.cpp:625`).
///
/// Свой RI в хранилище не лежит — его отсекает
/// [`NetDbStore::load_into`]. Сеть без единого RI бесполезна, поэтому
/// вызывающий следом решает, нужен ли reseed.
fn load_netdb(context: &mut RouterContext, datadir: &Path, net_id: i32) -> NetDbStore {
    let own = *context.own_ident_hash();
    let mut store = NetDbStore::new(datadir);
    let loaded = store.load_into(
        context.netdb_mut(),
        &own,
        uu_i2p::timestamp::now_ms(),
        net_id,
    );
    info!(
        loaded = loaded.routers.len(),
        rejected = loaded.rejected,
        malformed = loaded.malformed,
        unreadable = loaded.unreadable,
        "common: netDb загружен"
    );
    if loaded.routers.is_empty() {
        warn!("common: netDb пуст — роутер пока не с кем говорить");
    }
    store
}

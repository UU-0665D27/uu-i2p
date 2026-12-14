//! Конфигурация `common`: i2pd-совместимый `i2pd.conf`.
//!
//! Файл читается тем же INI-форматом, что и i2pd
//! (`boost::program_options::parse_config_file`, `libi2pd/Config.cpp:497`):
//! секции `[ssu2]`/`[ntcp2]`, строки `key = value`, комментарии `#`.
//! Разбор и приведение типов — `serde` поверх `config`; имена полей
//! [`Settings`] совпадают с именами опций i2pd, поэтому один и тот же
//! файл подходит и i2pd, и нам.
//!
//! ## Что берём из i2pd
//!
//! - общие: `datadir`, `netid`, `floodfill`, `reservedrange`, `nat`,
//!   `ipv4`, `ipv6`, `host`, `address4`, `address6`, `port`, `log`,
//!   `logfile`, `loglevel`;
//! - `[persist]`: `netdbinterval` (секунды, clamp 15..1800 —
//!   `NetDb::Start`, `NetDb.cpp:87-91`) и `profiles` (писать ли
//!   профили пиров, `Config.cpp:385`, по умолчанию `true`);
//! - `[limits]`: `zombies` — минимальный процент успешных сборок
//!   туннелей (`Config.cpp:104`);
//! - `[exploratory.inbound]`/`[exploratory.outbound]`: `length`,
//!   `quantity` — exploratory-пул (`Config.cpp:333-337`, дефолты
//!   2/2 хопа, 3/3 туннеля, разброс 0);
//! - `[ssu2]`/`[ntcp2]`: `enabled`, `published`, `port`, `version`;
//!   у `[ssu2]` ещё `mtu4`/`mtu6` (`0` — автоопределение по интерфейсу).
//!
//! Правила публикации адресов повторяют `RouterContext::NewRouterInfo`
//! (`libi2pd/RouterContext.cpp:100-200`): при `nat = false` внешним
//! адресом считается `address4`, иначе — `host`; для IPv6 — `address6`,
//! а `host` только при `ipv4 = false`; пустой адрес означает «не
//! публиковать» (`published` не выключает listener, только адрес).
//! Порт транспорта — `[ssu2] port`/`[ntcp2] port`, иначе общий `port`,
//! иначе случайный I2P-порт (`SelectRandomPort`, `RouterContext.cpp:104`).
//!
//! ## Отличия от i2pd (осознанные)
//!
//! - неизвестные секции и ключи игнорируются: у i2pd `variables_map`
//!   бросает `unknown_option`, но у нас ещё нет webconsole/прокси/SAM, а
//!   их строки в настоящем `i2pd.conf` не должны мешать запуску;
//! - повтор ключа — побеждает последнее значение (boost бросает
//!   `multiple_occurrences`);
//! - `--set key=value` перекрывает файл (в i2pd командная строка и файл
//!   конфликтуют);
//! - `ssu2.version`/`ntcp2.version` по умолчанию 2, а не 4: постквантовые
//!   версии (ML-KEM) не реализованы, явные 3/4/5 — [`Error::Unsupported`];
//! - `log = syslog` не поддерживается — [`Error::Unsupported`].

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    time::Duration,
};

use serde::Deserialize;
use tracing::warn;
use uu_i2p::reseed::ReseedOptions;

/// `netId` основного I2P (`libi2pd/Config.cpp:56`).
pub const DEFAULT_NET_ID: u8 = 2;

/// `datadir` по умолчанию — как у i2pd (`~/.i2pd`).
pub const DEFAULT_DATADIR: &str = "~/.i2pd";

/// `loglevel` по умолчанию (`libi2pd/Config.cpp:44`).
pub const DEFAULT_LOG_LEVEL: &str = "warn";

/// Единственная поддерживаемая версия транспорта.
///
/// Постквантовые варианты (SSU2 v3/4, NTCP2 v3/4/5, ML-KEM) — отдельная
/// итерация; здесь они отвергаются, а не «упрощаются».
pub const SUPPORTED_PROTOCOL_VERSION: u8 = 2;

/// Интервал сохранения netDb по умолчанию, с
/// (`persist.netdbinterval`, `Config.cpp:387`).
pub const DEFAULT_NETDB_INTERVAL_SECS: u64 = 60;

/// Нижняя граница `persist.netdbinterval`
/// (`NETDB_MIN_PERSIST_INTERVAL`, `NetDb.hpp:64`), с.
pub const MIN_NETDB_INTERVAL_SECS: u64 = 15;

/// Верхняя граница `persist.netdbinterval`
/// (`NETDB_MAX_PERSIST_INTERVAL`, `NetDb.hpp:65`), с.
pub const MAX_NETDB_INTERVAL_SECS: u64 = 30 * 60;

/// `reseed.threshold` по умолчанию (`Config.cpp:269`).
pub const DEFAULT_RESEED_THRESHOLD: u16 = 25;

/// `reseed.urls` по умолчанию — дословно список i2pd
/// (`Config.cpp:274-294`). Порядок не важен: серверы выбираются
/// случайно.
pub const DEFAULT_RESEED_URLS: &str = "https://reseed2.i2p.net/,\
https://reseed.diva.exchange/,\
https://reseed-fr.i2pd.xyz/,\
https://reseed.onion.im/,\
https://i2pseed.creativecowpat.net:8443/,\
https://coconut.incognet.io/,\
https://reseed-pl.i2pd.xyz/,\
https://www2.mk16.de/,\
https://i2p.novg.net/,\
https://reseed.stormycloud.org/,\
https://reseed.sahil.world/,\
https://i2p.diyarciftci.xyz/,\
https://furland.horoshij.space/reseed/,\
https://spiral.likogan.dev/,\
https://i2p.ntp.poweredbyberlin.de/,\
https://reseed2.i2pgit.org/,\
https://reseed.kiota.ch/,\
https://sto01.i2p-reseed.hosted-by-skhron.eu/,\
https://waw01.i2p-reseed.hosted-by-skhron.eu/";

/// `reseed.yggurls` по умолчанию — дословно список i2pd
/// (`Config.cpp:295-300`). Используется только при `SupportsMesh ()`.
pub const DEFAULT_YGG_RESEED_URLS: &str = "http://[324:71e:281a:9ed3::ace]:7070/,\
http://[301:65b9:c7cd:9a36::1]:18801/,\
http://[320:f09a:f09f:7acd::216]/,\
http://[316:f9e0:f22e:a74f::216]/";

/// Хопов в exploratory-туннеле по умолчанию
/// (`exploratory.inbound.length`/`outbound.length`, `Config.cpp:333`).
pub const DEFAULT_EXPLORATORY_LENGTH: i32 = 2;

/// Туннелей в направлении exploratory-пула по умолчанию
/// (`exploratory.inbound.quantity`/`outbound.quantity`,
/// `Config.cpp:335`).
pub const DEFAULT_EXPLORATORY_QUANTITY: i32 = 3;

/// Ошибка конфигурации.
#[derive(Debug)]
pub enum Error {
    /// Файл не разобрался (`config`/`serde`): синтаксис INI или тип значения.
    Parse(config::ConfigError),
    /// Опция понятна, но значение недопустимо.
    Invalid {
        /// Имя опции как в `i2pd.conf`.
        key: &'static str,
        /// Что было записано.
        value: String,
        /// Чего ждали.
        reason: &'static str,
    },
    /// Опция i2pd, которую мы пока не реализуем.
    Unsupported {
        /// Имя опции как в `i2pd.conf`.
        key: &'static str,
        /// Что было записано.
        value: String,
        /// Почему не поддерживается.
        reason: &'static str,
    },
}

impl Error {
    fn invalid(key: &'static str, value: &str, reason: &'static str) -> Self {
        Self::Invalid {
            key,
            value: value.to_owned(),
            reason,
        }
    }

    fn unsupported(key: &'static str, value: &str, reason: &'static str) -> Self {
        Self::Unsupported {
            key,
            value: value.to_owned(),
            reason,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(error) => write!(f, "i2pd.conf: {error}"),
            Self::Invalid { key, value, reason } | Self::Unsupported { key, value, reason } => {
                write!(f, "i2pd.conf: {key} = {value:?}: {reason}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Parse(error) => Some(error),
            Self::Invalid { .. } | Self::Unsupported { .. } => None,
        }
    }
}

impl From<config::ConfigError> for Error {
    fn from(error: config::ConfigError) -> Self {
        Self::Parse(error)
    }
}

/// Сырые значения файла — ровно то, что записано в `i2pd.conf`.
///
/// Отсутствующие ключи берут [`Default`]: дефолты совпадают с i2pd
/// (`libi2pd/Config.cpp`), кроме версии транспорта (см. модуль-доки).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)] // плоские ключи i2pd.conf
pub struct Settings {
    /// Каталог данных (ключи, в будущем `router.info`/netDb).
    pub datadir: String,
    /// `netId`.
    pub netid: u8,
    /// Флудфилл.
    pub floodfill: bool,
    /// Проверять ли чужие RI/соединения на reserved-диапазоны.
    pub reservedrange: bool,
    /// Считать ли себя за NAT (тогда внешний адрес — только `host`).
    pub nat: bool,
    /// Включить IPv4-транспорты.
    pub ipv4: bool,
    /// Включить IPv6-транспорты.
    pub ipv6: bool,
    /// Внешний IP, который публикуем в `RouterInfo`.
    pub host: String,
    /// Локальный IPv4, к которому биндятся сокеты.
    pub address4: String,
    /// Локальный IPv6, к которому биндятся сокеты.
    pub address6: String,
    /// Общий порт транспортов (0 — свободный).
    pub port: u16,
    /// Куда писать лог: `stdout`, `file` или `syslog`.
    pub log: String,
    /// Файл лога для `log = file`.
    pub logfile: String,
    /// Минимальный уровень: `debug`, `info`, `warn`, `error`, `none`.
    pub loglevel: String,
    /// Секция `[reseed]`.
    pub reseed: Reseed,
    /// Секция `[meshnets]`.
    pub meshnets: MeshNets,
    /// Секция `[persist]`.
    pub persist: Persist,
    /// Секция `[limits]`.
    pub limits: Limits,
    /// Секция `[exploratory]`.
    pub exploratory: Exploratory,
    /// Секция `[ssu2]` (плюс `ssu2.mtu4`/`ssu2.mtu6`).
    pub ssu2: Ssu2,
    /// Секция `[ntcp2]`.
    pub ntcp2: Transport,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            datadir: DEFAULT_DATADIR.to_owned(),
            netid: DEFAULT_NET_ID,
            floodfill: false,
            reservedrange: true,
            nat: true,
            ipv4: true,
            ipv6: false,
            host: String::new(),
            address4: String::new(),
            address6: String::new(),
            port: 0,
            log: String::new(),
            logfile: String::new(),
            loglevel: DEFAULT_LOG_LEVEL.to_owned(),
            reseed: Reseed::default(),
            meshnets: MeshNets::default(),
            persist: Persist::default(),
            limits: Limits::default(),
            exploratory: Exploratory::default(),
            ssu2: Ssu2::default(),
            ntcp2: Transport::default(),
        }
    }
}

impl Settings {
    /// Разбирает текст `i2pd.conf` и накладывает переопределения.
    ///
    /// `overrides` — пары `(ключ, значение)` из `--set`/CLI; они
    /// применяются поверх файла (`sanitize` не нужен: ключи — это имена
    /// опций i2pd).
    ///
    /// # Errors
    ///
    /// [`Error::Parse`]: синтаксис INI или тип значения (например,
    /// `port = abc`).
    pub fn load(text: &str, overrides: &[(String, String)]) -> Result<Self, Error> {
        let mut builder = config::Config::builder()
            .add_source(config::File::from_str(text, config::FileFormat::Ini));
        for (key, value) in overrides {
            builder = builder.set_override(key.as_str(), value.as_str())?;
        }
        Ok(builder.build()?.try_deserialize()?)
    }

    /// Проверяет значения и приводит их к типам роутера.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] — адрес/уровень лога/набор семей разобран, но
    /// непригоден; [`Error::Unsupported`] — опция i2pd, которую мы не
    /// реализуем (`syslog`, постквантовые версии).
    pub fn resolve(self) -> Result<Config, Error> {
        let (host, address4, address6) = resolve_addresses(&self)?;
        let (yggdrasil, yggdrasil_address) = resolve_yggdrasil(&self.meshnets)?;

        check_zombies(self.limits.zombies)?;

        let log = LogTarget::parse(self.log.trim())?;
        let logfile = if self.logfile.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(self.logfile.trim()))
        };
        if log == LogTarget::File && logfile.is_none() {
            return Err(Error::invalid(
                "logfile",
                "",
                "log = file требует непустой logfile",
            ));
        }
        let log_level = LogLevel::parse(self.loglevel.trim())?;

        self.ssu2.transport().check("ssu2")?;
        self.ntcp2.check("ntcp2")?;

        // `NetDb::Start` (`NetDb.cpp:87-91`): clamp, а не ошибка —
        // i2pd молча чинит неверный интервал.
        // Отрицательное значение тоже упирается в минимум, как в i2pd.
        let min = i32::try_from(MIN_NETDB_INTERVAL_SECS).unwrap_or(i32::MIN);
        let max = i32::try_from(MAX_NETDB_INTERVAL_SECS).unwrap_or(i32::MAX);
        let netdb_secs = u64::try_from(self.persist.netdbinterval.clamp(min, max))
            .unwrap_or(MIN_NETDB_INTERVAL_SECS);

        // i2pd передаёт значения как `int` в `TunnelPool`
        // (`Tunnel.cpp:995-999`), где клампятся только сверху
        // (`TunnelPool.cpp:47-52`). Отрицательное число хопов у i2pd
        // даёт пустой список пиров (нулевой туннель, у нас пока
        // `TODO(tunnels)`), поэтому снизу упираем в 0.
        let exploratory = ExploratoryConfig {
            inbound_hops: usize::try_from(self.exploratory.inbound.length.max(0)).unwrap_or(0),
            outbound_hops: usize::try_from(self.exploratory.outbound.length.max(0)).unwrap_or(0),
            inbound_count: usize::try_from(self.exploratory.inbound.quantity.max(0)).unwrap_or(0),
            outbound_count: usize::try_from(self.exploratory.outbound.quantity.max(0)).unwrap_or(0),
        };
        if !self.ssu2.enabled && !self.ntcp2.enabled {
            return Err(Error::invalid(
                "ssu2.enabled",
                "false",
                "оба транспорта выключены — роутеру не с кем говорить",
            ));
        }

        let reseed = resolve_reseed(&self.reseed)?;

        Ok(Config {
            datadir: self.datadir,
            net_id: self.netid,
            floodfill: self.floodfill,
            reserved_range: self.reservedrange,
            nat: self.nat,
            ipv4: self.ipv4,
            ipv6: self.ipv6,
            selected_port: uu_i2p::net_util::select_random_port(),
            yggdrasil,
            yggdrasil_address,
            host,
            address4,
            address6,
            port: self.port,
            log,
            logfile,
            log_level,
            netdb_interval: Duration::from_secs(netdb_secs),
            persist_profiles: self.persist.profiles,
            zombies: self.limits.zombies,
            reseed,
            exploratory,
            ssu2: TransportConfig {
                enabled: self.ssu2.enabled,
                published: self.ssu2.published,
                port: self.ssu2.port,
            },
            ssu2_mtu4: self.ssu2.mtu4,
            ssu2_mtu6: self.ssu2.mtu6,
            ntcp2: TransportConfig {
                enabled: self.ntcp2.enabled,
                published: self.ntcp2.published,
                port: self.ntcp2.port,
            },
        })
    }
}

/// Секция `[reseed]` (`Config.cpp:266-302`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Reseed {
    /// Проверять ли подпись SU3.
    pub verify: bool,
    /// Минимум RI, ниже которого нужен reseed.
    pub threshold: u16,
    /// Локальный `.su3` или `https://`-URL.
    pub file: String,
    /// Локальный `.zip`.
    pub zipfile: String,
    /// HTTP/SOCKS-прокси (не поддержан — [`Error::Unsupported`]).
    pub proxy: String,
    /// HTTPS-серверы через запятую.
    pub urls: String,
    /// Yggdrasil-серверы reseed'а (`reseed.yggurls`). Читаются всегда,
    /// используются только при `meshnets.yggdrasil` и найденном
    /// локальном Yggdrasil-адресе (`Reseed.cpp:118-127`).
    pub yggurls: String,
    /// Следовать ли редиректам 301/302/307.
    pub followredirect: bool,
}

impl Default for Reseed {
    fn default() -> Self {
        Self {
            verify: false,
            threshold: DEFAULT_RESEED_THRESHOLD,
            file: String::new(),
            zipfile: String::new(),
            proxy: String::new(),
            urls: DEFAULT_RESEED_URLS.to_owned(),
            yggurls: DEFAULT_YGG_RESEED_URLS.to_owned(),
            followredirect: false,
        }
    }
}

/// Секция `[meshnets]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct MeshNets {
    /// `meshnets.yggdrasil` — включить Yggdrasil-транспорт (NTCP2 mesh).
    pub yggdrasil: bool,
    /// `meshnets.yggaddress` — какой Yggdrasil-адрес публиковать.
    /// Пусто — найти первый локальный (`GetYggdrasilAddress`).
    pub yggaddress: String,
}

/// Секция `[persist]`.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct Persist {
    /// Интервал сохранения netDb, с; i2pd берёт `int`
    /// (`Config.cpp:387`), диапазон чинит `NetDb::Start`.
    pub netdbinterval: i32,
    /// `persist.profiles` — писать ли профили пиров на диск
    /// (`Config.cpp:385`, по умолчанию `true`).
    pub profiles: bool,
}

impl Default for Persist {
    fn default() -> Self {
        Self {
            netdbinterval: i32::try_from(DEFAULT_NETDB_INTERVAL_SECS).unwrap_or(60),
            profiles: true,
        }
    }
}

/// Секция `[limits]`.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct Limits {
    /// `limits.zombies` — минимальный процент успешных сборок туннелей,
    /// ниже которого netDb не даёт RI истекать (`Config.cpp:104`).
    pub zombies: f64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { zombies: 0.0 }
    }
}

/// `limits.zombies` участвует в сравнении `rate < zombies`; `NaN`
/// сделал бы его всегда ложным, а `±∞` — всегда истинным, поэтому
/// значение обязано быть конечным (в отличие от i2pd, где boost
/// молча пропускает `nan`).
fn check_zombies(zombies: f64) -> Result<(), Error> {
    if zombies.is_finite() {
        Ok(())
    } else {
        Err(Error::invalid(
            "limits.zombies",
            &zombies.to_string(),
            "нужно конечное число",
        ))
    }
}

/// Exploratory-пул: размеры, которые i2pd передаёт в
/// `CreateTunnelPool` (`Tunnel.cpp:995-999`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExploratoryConfig {
    /// Хопов во входящем туннеле.
    pub inbound_hops: usize,
    /// Хопов в исходящем туннеле.
    pub outbound_hops: usize,
    /// Входящих туннелей.
    pub inbound_count: usize,
    /// Исходящих туннелей.
    pub outbound_count: usize,
}

/// Секция `[exploratory]`.
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(default)]
pub struct Exploratory {
    /// `[exploratory.inbound]`.
    pub inbound: ExploratoryDirection,
    /// `[exploratory.outbound]`.
    pub outbound: ExploratoryDirection,
}

/// `[exploratory.inbound]`/`[exploratory.outbound]`.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct ExploratoryDirection {
    /// `length` — хопов в туннеле.
    pub length: i32,
    /// `quantity` — туннелей в направлении.
    pub quantity: i32,
}

impl Default for ExploratoryDirection {
    fn default() -> Self {
        Self {
            length: DEFAULT_EXPLORATORY_LENGTH,
            quantity: DEFAULT_EXPLORATORY_QUANTITY,
        }
    }
}

/// Секция `[ssu2]`: поля [`Transport`] плюс MTU (`ssu2.mtu4`/`ssu2.mtu6`).
///
/// Отдельная структура, а не поля в [`Transport`], потому что MTU есть
/// только у SSU2 (`Config.cpp:358-359`); `[ntcp2] mtu4` i2pd не читает.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct Ssu2 {
    /// Включён ли транспорт.
    pub enabled: bool,
    /// Публиковать ли адрес в `RouterInfo`.
    pub published: bool,
    /// Порт транспорта (0 — общий `port`).
    pub port: u16,
    /// Версия протокола.
    pub version: u8,
    /// `ssu2.mtu4`: MTU для IPv4 (`0` — определить по интерфейсу).
    pub mtu4: u16,
    /// `ssu2.mtu6`: MTU для IPv6 (`0` — определить по интерфейсу).
    pub mtu6: u16,
}

impl Default for Ssu2 {
    fn default() -> Self {
        let transport = Transport::default();
        Self {
            enabled: transport.enabled,
            published: transport.published,
            port: transport.port,
            version: transport.version,
            mtu4: 0,
            mtu6: 0,
        }
    }
}

impl Ssu2 {
    /// Транспортная часть (`enabled`/`published`/`port`/`version`).
    const fn transport(self) -> Transport {
        Transport {
            enabled: self.enabled,
            published: self.published,
            port: self.port,
            version: self.version,
        }
    }
}

/// Секция транспорта (`[ssu2]`/`[ntcp2]`).
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(default)]
pub struct Transport {
    /// Включён ли транспорт.
    pub enabled: bool,
    /// Публиковать ли адрес в `RouterInfo`.
    pub published: bool,
    /// Порт транспорта (0 — общий `port`).
    pub port: u16,
    /// Версия протокола (поддерживается только
    /// [`SUPPORTED_PROTOCOL_VERSION`]).
    pub version: u8,
}

impl Default for Transport {
    fn default() -> Self {
        Self {
            enabled: true,
            published: true,
            port: 0,
            version: SUPPORTED_PROTOCOL_VERSION,
        }
    }
}

impl Transport {
    /// Проверяет версию протокола.
    fn check(self, section: &'static str) -> Result<(), Error> {
        if self.version == SUPPORTED_PROTOCOL_VERSION {
            return Ok(());
        }
        let key = match section {
            "ssu2" => "ssu2.version",
            _ => "ntcp2.version",
        };
        Err(Error::unsupported(
            key,
            &self.version.to_string(),
            "поддерживается только версия 2 (постквантовые — итерация 28)",
        ))
    }
}

/// Проверенная конфигурация роутера.
#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)] // плоские ключи i2pd.conf
pub struct Config {
    /// Каталог данных (может начинаться с `~`).
    pub datadir: String,
    /// `netId`.
    pub net_id: u8,
    /// Флудфилл.
    pub floodfill: bool,
    /// `reservedrange`: `false` — принимать и публиковать reserved-адреса.
    pub reserved_range: bool,
    /// `nat`: `true` — внешний адрес только из `host`.
    pub nat: bool,
    /// IPv4 включён.
    pub ipv4: bool,
    /// IPv6 включён.
    pub ipv6: bool,
    /// `meshnets.yggdrasil` — публиковать NTCP2 mesh-адрес.
    pub yggdrasil: bool,
    /// `meshnets.yggaddress`; `None` — найти локальный при старте
    /// (`GetYggdrasilAddress`, `util.cpp:700-790`).
    pub yggdrasil_address: Option<Ipv6Addr>,
    /// `host` — внешний IP.
    pub host: Option<IpAddr>,
    /// `address4` — локальный IPv4 для bind.
    pub address4: Option<IpAddr>,
    /// `address6` — локальный IPv6 для bind.
    pub address6: Option<IpAddr>,
    /// Общий порт транспортов (`0` — выбрать случайный).
    pub port: u16,
    /// Порт, которым заменяется `0`: `SelectRandomPort`
    /// (`RouterContext.cpp:250-260`, диапазон `[9111, 30777)` без
    /// reserved-портов).
    ///
    /// i2pd выбирает его один раз в `NewRouterInfo` и использует для всех
    /// адресов, у которых порт не задан явно.
    pub selected_port: u16,
    /// Куда писать лог.
    pub log: LogTarget,
    /// Файл лога.
    pub logfile: Option<PathBuf>,
    /// Минимальный уровень лога.
    pub log_level: LogLevel,
    /// Как часто сохранять netDb на диск (clamp 15..1800 с,
    /// `persist.netdbinterval`).
    pub netdb_interval: Duration,
    /// `persist.profiles` — писать ли профили пиров на диск.
    pub persist_profiles: bool,
    /// `limits.zombies` — минимальный процент успешных сборок туннелей.
    pub zombies: f64,
    /// Reseed (`reseed.*`).
    pub reseed: ReseedOptions,
    /// Exploratory-пул (`exploratory.*`).
    pub exploratory: ExploratoryConfig,
    /// SSU2.
    pub ssu2: TransportConfig,
    /// `ssu2.mtu4` (`0` — автоопределение, как в i2pd).
    pub ssu2_mtu4: u16,
    /// `ssu2.mtu6` (`0` — автоопределение, как в i2pd).
    pub ssu2_mtu6: u16,
    /// NTCP2.
    pub ntcp2: TransportConfig,
}

impl Config {
    /// IP, к которому биндятся сокеты (`address4`/`address6`, иначе
    /// unspecified нужного семейства).
    ///
    /// У ygg-only роутера (`ipv4 = ipv6 = false`) это unspecified IPv6,
    /// но SSU2 не поднимается вовсе, а NTCP2 биндится на сам
    /// Yggdrasil-адрес (`NTCP2.cpp:1852-1854`).
    #[must_use]
    pub fn bind_ip(&self) -> IpAddr {
        if self.ipv4 {
            self.address4.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        } else {
            self.address6.unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        }
    }

    /// Порт транспорта: свой, иначе общий, иначе [`Self::selected_port`].
    ///
    /// Так же i2pd: `ntcp2.port`, иначе `port`, иначе `SelectRandomPort`
    /// (`RouterContext.cpp:104-105`, `:155-160`).
    #[must_use]
    pub const fn transport_port(&self, transport: TransportConfig) -> u16 {
        if transport.port != 0 {
            transport.port
        } else if self.port != 0 {
            self.port
        } else {
            self.selected_port
        }
    }

    /// Адрес bind для транспорта.
    #[must_use]
    pub fn bind_addr(&self, transport: TransportConfig) -> SocketAddr {
        SocketAddr::new(self.bind_ip(), self.transport_port(transport))
    }

    /// IPv4-адрес, который публикуем в `RouterInfo`, или `None`.
    ///
    /// `RouterContext::NewRouterInfo` (`RouterContext.cpp:138-150`): при
    /// `nat = false` внешний адрес — `address4`, иначе `host`. i2pd
    /// подменяет чужое семейство на `0.0.0.0`; для нас это равнозначно
    /// «не публиковать».
    #[must_use]
    pub fn advertise_v4(&self, transport: TransportConfig) -> Option<IpAddr> {
        if !transport.published || !self.ipv4 {
            return None;
        }
        if !self.nat
            && let Some(ip) = self.address4
        {
            return Some(ip);
        }
        self.host.filter(IpAddr::is_ipv4)
    }

    /// IPv6-адрес, который публикуем в `RouterInfo`, или `None`.
    ///
    /// `RouterContext::NewRouterInfo` (`RouterContext.cpp:150-180`):
    /// `address6`, а `host` — только когда IPv4 не публикуется
    /// (`if (host.empty () && !ipv4)`).
    #[must_use]
    pub fn advertise_v6(&self, transport: TransportConfig) -> Option<IpAddr> {
        if !transport.published || !self.ipv6 {
            return None;
        }
        if let Some(ip) = self.address6 {
            return Some(ip);
        }
        if self.ipv4 {
            return None;
        }
        self.host.filter(IpAddr::is_ipv6)
    }

    /// IP, который публикуем в `RouterInfo`, или `None` — не публикуем.
    ///
    /// Для SSU2 выбираем семейство по тем же правилам, что и раньше:
    /// при `ipv4` — v4-адрес, иначе v6. NTCP2 публикует **оба**
    /// семейства, если они включены (`Transports.cpp:1590-1605`),
    /// поэтому бинарник зовёт [`Self::advertise_v4`]/[`Self::advertise_v6`].
    #[must_use]
    pub fn advertise(&self, transport: TransportConfig) -> Option<IpAddr> {
        if self.ipv4 {
            self.advertise_v4(transport)
        } else {
            self.advertise_v6(transport)
        }
    }

    /// Разрешено ли публиковать reserved-адрес (loopback и т.п.).
    ///
    /// Наш `RouterConfig` не публикует такие адреса по умолчанию, а в
    /// i2pd ровно это разрешает `reservedrange = false`; поэтому флаг
    /// пробрасывается из него, а не задаётся отдельной опцией.
    #[must_use]
    pub const fn allow_reserved_advertise(&self) -> bool {
        !self.reserved_range
    }

    /// План v6-слушателя NTCP2 — `Transports::Start`
    /// (`Transports.cpp:222`), `NTCP2Server::Start`
    /// (`NTCP2.cpp:1831-1852`) и `RouterContext::NewRouterInfo`
    /// (`RouterContext.cpp:138-215`).
    ///
    /// `None` — v6-сокет не нужен: обычного v6-адреса нет и mesh
    /// выключен. Иначе возвращает адрес bind и адрес для RI.
    ///
    /// Правила i2pd:
    ///
    /// - NTCP2-сервер поднимается при `ntcp2.enabled` **или** mesh
    ///   (он несёт Yggdrasil);
    /// - обычный v6-адрес в RI есть, только если транспорт включён и
    ///   `NewRouterInfo` его добавляет (опубликованный — при
    ///   `ntcp2.published`, неопубликованный — при выключенном IPv4);
    /// - без обычного v6 слушатель привязывается к ygg-адресу, с
    ///   обычным v6 — один слушатель на `[::]` принимает оба.
    #[must_use]
    pub fn ntcp2_v6_plan(&self, yggdrasil: Option<Ipv6Addr>) -> Option<Ntcp2V6Plan> {
        let port = self.transport_port(self.ntcp2);
        let advertise_v6 = self.advertise_v6(self.ntcp2);
        let clearnet = self.ntcp2.enabled && self.ipv6 && (advertise_v6.is_some() || !self.ipv4);
        if !clearnet && yggdrasil.is_none() {
            return None;
        }
        let bind = match yggdrasil {
            Some(ygg) if !self.ipv6 => SocketAddr::new(IpAddr::V6(ygg), port),
            Some(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            None => SocketAddr::new(
                self.address6.unwrap_or(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                port,
            ),
        };
        // В RI идёт обычный v6-адрес; если его нет, слушатель — несущий
        // слой mesh, и публикуется сам ygg-адрес (`if (ygg)`).
        let advertise = if clearnet {
            advertise_v6
        } else {
            yggdrasil.map(IpAddr::V6)
        };
        Some(Ntcp2V6Plan { bind, advertise })
    }
}

/// План v6-слушателя NTCP2, см. [`Config::ntcp2_v6_plan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ntcp2V6Plan {
    /// Адрес bind v6-acceptor'а.
    pub bind: SocketAddr,
    /// Адрес этого endpoint'а в `RouterInfo`; `None` — неопубликованный
    /// v6 (только caps), `Some` — опубликованный (обычный или mesh).
    pub advertise: Option<IpAddr>,
}

/// Проверенная секция транспорта.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportConfig {
    /// Включён.
    pub enabled: bool,
    /// Публикуем адрес.
    pub published: bool,
    /// Порт (0 — общий `port`).
    pub port: u16,
}

/// Куда писать лог.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogTarget {
    /// Стандартный вывод.
    Stdout,
    /// Файл [`Config::logfile`].
    File,
}

impl LogTarget {
    fn parse(raw: &str) -> Result<Self, Error> {
        match raw.to_ascii_lowercase().as_str() {
            "" | "stdout" => Ok(Self::Stdout),
            "file" => Ok(Self::File),
            "syslog" => Err(Error::unsupported(
                "log",
                raw,
                "syslog не реализован, используй stdout или file",
            )),
            _ => Err(Error::invalid(
                "log",
                raw,
                "ожидается stdout, file или syslog",
            )),
        }
    }
}

/// Минимальный уровень лога.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    /// `debug`.
    Debug,
    /// `info`.
    Info,
    /// `warn`.
    Warn,
    /// `error`.
    Error,
    /// `none` — выключить.
    None,
}

impl LogLevel {
    fn parse(raw: &str) -> Result<Self, Error> {
        match raw.to_ascii_lowercase().as_str() {
            "debug" => Ok(Self::Debug),
            "info" => Ok(Self::Info),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            "none" => Ok(Self::None),
            _ => Err(Error::invalid(
                "loglevel",
                raw,
                "ожидается debug, info, warn, error или none",
            )),
        }
    }

    /// Прямая директива для `tracing_subscriber::EnvFilter`.
    #[must_use]
    pub const fn filter(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::None => "off",
        }
    }
}

/// Разбирает непустой IP из опции (пустое значение — `None`).
fn parse_ip(key: &'static str, raw: &str) -> Result<Option<IpAddr>, Error> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    raw.parse()
        .map(Some)
        .map_err(|_| Error::invalid(key, raw, "ожидается IP-адрес"))
}

/// Разобранные `host`, `address4`, `address6` (в этом порядке).
type ResolvedAddresses = (Option<IpAddr>, Option<IpAddr>, Option<IpAddr>);

/// Разбирает `host`/`address4`/`address6` и проверяет семейства.
///
/// `ipv4 = ipv4 = false` допустимо только с `meshnets.yggdrasil`
/// (`Transports.cpp:1655-1661`): единственный транспорт — NTCP2 через
/// Yggdrasil. Адрес не своего семейства бесполезен (`NewRouterInfo`,
/// `RouterContext.cpp:138-180`), а `host` для IPv6 нужен только при
/// `ipv4 = false`.
fn resolve_addresses(settings: &Settings) -> Result<ResolvedAddresses, Error> {
    let host = parse_ip("host", &settings.host)?;
    let address4 = parse_ip("address4", &settings.address4)?;
    let address6 = parse_ip("address6", &settings.address6)?;
    if let Some(ip) = address4
        && !ip.is_ipv4()
    {
        return Err(Error::invalid("address4", &settings.address4, "нужен IPv4"));
    }
    if let Some(ip) = address6
        && !ip.is_ipv6()
    {
        return Err(Error::invalid("address6", &settings.address6, "нужен IPv6"));
    }
    if !settings.ipv4 && !settings.ipv6 && !settings.meshnets.yggdrasil {
        return Err(Error::invalid(
            "ipv4",
            "false",
            "ipv4 и ipv6 выключены — роутеру нечего слушать",
        ));
    }
    if !settings.ipv4
        && settings.ipv6
        && let Some(ip) = host
        && !ip.is_ipv6()
    {
        return Err(Error::invalid(
            "host",
            &settings.host,
            "при ipv4 = false нужен IPv6",
        ));
    }
    Ok((host, address4, address6))
}

/// Разбирает `[meshnets]` (`Transports.cpp:1573-1593`).
///
/// Пустой `yggaddress` — `(true, None)`: адрес ищется при старте
/// (`GetYggdrasilAddress`, `util.cpp:784-787`). Валидный, но не-Yggdrasil
/// адрес i2pd не считает ошибкой: пишет warning и выключает mesh.
/// Локальность проверяется в бинарнике (`IsLocalAddress`), потому что
/// требует интерфейсов.
///
/// `ntcp2.enabled` здесь не проверяется: i2pd создаёт NTCP2-сервер и
/// публикует mesh-адрес и при выключенном NTCP2
/// (`if (enableNTCP2 || SupportsMesh ())`, `Transports.cpp:219-228`;
/// `Transports.cpp:1605-1612`).
fn resolve_yggdrasil(meshnets: &MeshNets) -> Result<(bool, Option<Ipv6Addr>), Error> {
    if !meshnets.yggdrasil {
        return Ok((false, None));
    }
    let raw = meshnets.yggaddress.trim();
    if raw.is_empty() {
        // Адрес ищется при старте (`GetYggdrasilAddress`,
        // `util.cpp:784-787`).
        return Ok((true, None));
    }
    match parse_ip("meshnets.yggaddress", raw)? {
        Some(IpAddr::V6(addr)) if uu_i2p::net_util::is_yggdrasil_v6(addr) => Ok((true, Some(addr))),
        // i2pd: `Can't find Yggdrasil address`, `ygg = false`
        // (`Transports.cpp:1579-1586`) — роутер продолжает работу.
        _ => {
            warn!(address = %raw, "conf: meshnets.yggaddress не из 0200::/7, mesh отключён");
            Ok((false, None))
        }
    }
}

/// Проверяет `[reseed]` и собирает [`ReseedOptions`].
///
/// `reseed.proxy` разбирается по правилам `i2p::http::URL`
/// (`Reseed.cpp:625-645`): плохой URL — ошибка, как и
/// `Reseed: Bad proxy url` в i2pd. `reseed.yggurls` читается всегда
/// (`Reseed.cpp:121-127`), а используется только при включённом mesh —
/// гейт в [`uu_i2p::reseed::ReseedCandidates`], потому что он требует
/// найденного локального Yggdrasil-адреса.
fn resolve_reseed(reseed: &Reseed) -> Result<ReseedOptions, Error> {
    let proxy = match reseed.proxy.trim() {
        "" => None,
        raw => Some(uu_i2p::reseed_proxy::parse_proxy(raw).map_err(|_| {
            Error::invalid(
                "reseed.proxy",
                raw,
                "плохой URL прокси: нужен http:// или socks://",
            )
        })?),
    };
    Ok(ReseedOptions {
        proxy,
        verify: reseed.verify,
        threshold: reseed.threshold,
        file: reseed.file.trim().to_owned(),
        zipfile: reseed.zipfile.trim().to_owned(),
        urls: split_list(&reseed.urls),
        yggurls: split_list(&reseed.yggurls),
        follow_redirect: reseed.followredirect,
    })
}

/// Разбивает список i2pd (`a,b,c`) на непустые элементы.
fn split_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Раскрывает ведущий `~` в домашний каталог.
///
/// i2pd подставляет домашний каталог в `datadir = ~/.i2pd`; `home`
/// передаётся снаружи, чтобы функция оставалась без обращения к env.
///
/// # Errors
///
/// [`Error::Invalid`], если путь начинается с `~`, а `home` неизвестен.
pub fn expand_tilde(raw: &str, home: Option<&str>) -> Result<PathBuf, Error> {
    if raw == "~" || raw.starts_with("~/") {
        let Some(home) = home else {
            return Err(Error::invalid(
                "datadir",
                raw,
                "неизвестен домашний каталог для `~`",
            ));
        };
        let rest = &raw[1..];
        return Ok(PathBuf::from(format!("{home}{rest}")));
    }
    Ok(PathBuf::from(raw))
}

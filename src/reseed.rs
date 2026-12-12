//! Reseed: первичное наполнение netDb из SU3/ZIP и reseed-серверов.
//!
//! Повторяет `Reseeder` из `libi2pd/Reseed.cpp`:
//!
//! - `Bootstrap` (`Reseed.cpp:55-97`): `reseed.file` (локальный `.su3`
//!   или `https://`-URL), иначе `reseed.zipfile`, иначе опрос
//!   `reseed.urls` до 10 попыток с паузой [`RESEED_WAITING_INTERVAL`] и
//!   общим лимитом [`RESEED_GIVEUP_TIMEOUT`];
//! - `ProcessSU3Stream` (`Reseed.cpp:213-336`) — разбор в
//!   [`crate::su3`], при `reseed.verify` — сырая RSA-подпись по
//!   сертификатам из `certificates/reseed/*.crt`;
//! - `ProcessZIPStream` (`Reseed.cpp:350-513`) — разбор в
//!   [`crate::reseed_zip`], вставка `RouterInfo` в netDb и проверка
//!   «слишком старых» роутеров (больше половины старше 270 часов —
//!   очистить netDb, «Mammoth's shit», `Reseed.cpp:494-512`);
//! - `LoadCertificates`/`LoadCertificate` (`Reseed.cpp:536-620`) —
//!   CN издателя и RSA-модуль из PEM-сертификата;
//! - `HttpsRequest`/`ReseedRequest`/`YggdrasilRequest`
//!   (`Reseed.cpp:623-883`) — HTTPS без проверки сертификата
//!   (`verify_none`), `GET` с полным URL в request-target,
//!   `User-Agent: Wget/1.11.4`, редиректы 301/302/307 при
//!   `reseed.followredirect`.
//!
//! ## Швы
//!
//! - [`ReseedSource`] — откуда брать байты SU3 (HTTPS или подделка в
//!   тестах/фаззере);
//! - [`ReseedTarget`] — куда складывать `RouterInfo` (netDb
//!   [`crate::router_context::RouterContext`] или подделка);
//! - [`crate::router::Clock`] — текущее время для проверки возраста.
//!
//! Разбор SU3 и ZIP — чистые функции в [`crate::su3`] и
//! [`crate::reseed_zip`]; здесь только оркестрация, вставка и I/O.
//!
//! `reseed.proxy` (`http://` — CONNECT, `socks://` — SOCKS5 без
//! авторизации) разбирается в [`crate::reseed_proxy`] и передаётся в
//! [`HttpsReseedSource::with_proxy`].
//!
//! ## Что не реализовано
//!
//! - `reseed.yggurls` (`YggdrasilRequest`, `Reseed.cpp:837-895`) —
//!   reseed через Yggdrasil; конфиг отвергает непустые `yggurls` при
//!   `meshnets.yggdrasil = true`.

use crate::netdb::NETDB_MAX_EXPIRATION_TIMEOUT;
use crate::reseed_zip::{self, ZipArchive, ZipStop};
use crate::router::Clock;
use crate::su3::{self, Su3, Su3Error};
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};

mod https;
pub use https::HttpsReseedSource;

/// Сколько попыток опросить reseed-серверы (`MAX_NUM_RESEED_ATTEMPTS`,
/// `Reseed.h`).
pub const MAX_NUM_RESEED_ATTEMPTS: usize = 10;

/// Таймаут подключения к reseed-серверу (`RESEED_CONNECT_TIMEOUT`), с.
pub const RESEED_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Таймаут обмена с reseed-сервером (`RESEED_EXCHANGE_TIMEOUT`), с.
pub const RESEED_EXCHANGE_TIMEOUT: Duration = Duration::from_secs(60);

/// Пауза между неудачными сериями попыток (`RESEED_WAITING_INTERVAL`), с.
pub const RESEED_WAITING_INTERVAL: Duration = Duration::from_secs(30);

/// Общий лимит времени на reseed с серверов (`RESEED_GIVEUP_TIMEOUT`), с.
pub const RESEED_GIVEUP_TIMEOUT: Duration = Duration::from_secs(180);

/// Максимум редиректов (`RESEED_MAX_NUM_REDIRECTS`).
pub const RESEED_MAX_NUM_REDIRECTS: usize = 5;

/// Минимум флудфиллов, при котором reseed не нужен
/// (`NETDB_MIN_FLOODFILLS`, `NetDb.hpp:50`); определение — в
/// [`crate::netdb`].
pub use crate::netdb::NETDB_MIN_FLOODFILLS;

/// Возраст RI, после которого он считается «устаревшим» при reseed'е:
/// 10 × [`NETDB_MAX_EXPIRATION_TIMEOUT`] = 270 часов
/// (`Reseed.cpp:494`).
pub const RESEED_OUTDATED_TIMEOUT: Duration =
    Duration::from_secs(10 * NETDB_MAX_EXPIRATION_TIMEOUT.as_secs());

/// `User-Agent` reseed-запроса (`Reseed.cpp:784`).
pub const RESEED_USER_AGENT: &str = "Wget/1.11.4";

/// Опции reseed'а — значения `reseed.*` из `i2pd.conf`
/// (`Config.cpp:266-302`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReseedOptions {
    /// `reseed.verify` — проверять ли подпись SU3.
    pub verify: bool,
    /// `reseed.threshold` — минимум RI, ниже которого нужен reseed.
    pub threshold: u16,
    /// `reseed.file` — локальный `.su3` или `https://`-URL.
    pub file: String,
    /// `reseed.zipfile` — локальный `.zip`.
    pub zipfile: String,
    /// `reseed.urls` — HTTPS-серверы через запятую.
    pub urls: Vec<String>,
    /// `reseed.followredirect`.
    pub follow_redirect: bool,
    /// `reseed.proxy`; `None` — прямое соединение.
    pub proxy: Option<crate::reseed_proxy::ProxyUrl>,
}

impl Default for ReseedOptions {
    fn default() -> Self {
        Self {
            verify: false,
            threshold: 25,
            file: String::new(),
            zipfile: String::new(),
            urls: Vec::new(),
            follow_redirect: false,
            proxy: None,
        }
    }
}

impl ReseedOptions {
    /// Пора ли делать reseed при старте (`NetDb::Start`,
    /// `NetDb.cpp:69-75`).
    ///
    /// Первое условие: RI меньше `reseed.threshold` **или** флудфиллов
    /// меньше [`NETDB_MIN_FLOODFILLS`]. Второе — «нет ни одного
    /// роутера, к которому можно подключиться», его проверяет
    /// [`needs_reseed_without_peers`].
    #[must_use]
    pub fn below_threshold(&self, routers: usize, floodfills: usize) -> bool {
        routers < usize::from(self.threshold) || floodfills < NETDB_MIN_FLOODFILLS
    }
}

/// Требуется ли reseed по состоянию netDb (`NetDb::Start`).
#[must_use]
pub fn needs_reseed(
    options: &ReseedOptions,
    routers: usize,
    floodfills: usize,
    has_usable_peer: bool,
) -> bool {
    options.below_threshold(routers, floodfills) || !has_usable_peer
}

/// Ошибка скачивания/разбора reseed'а.
#[derive(Debug)]
pub enum ReseedError {
    /// SU3 не разобрался ([`Su3Error`]).
    Su3(Su3Error),
    /// Ошибка файла/сокета.
    Io(io::Error),
    /// Ошибка TLS.
    Tls(String),
    /// URL не разобрался.
    Url(String),
    /// Сервер ответил не 200.
    Http {
        /// Код ответа.
        status: u16,
        /// Что запрашивали.
        uri: String,
    },
    /// Слишком много редиректов.
    TooManyRedirects,
    /// Функциональность не поддержана (Yggdrasil).
    Unsupported(&'static str),
    /// Истёк таймаут.
    Timeout,
    /// Ответ обрезан/не разобрался.
    MalformedResponse(&'static str),
}

impl fmt::Display for ReseedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Su3(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Tls(e) => write!(f, "tls error: {e}"),
            Self::Url(e) => write!(f, "failed to parse url: {e}"),
            Self::Http { status, uri } => {
                write!(f, "failed to reseed from {uri}, http code {status}")
            }
            Self::TooManyRedirects => f.write_str("too many redirects"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Timeout => f.write_str("timeout"),
            Self::MalformedResponse(what) => write!(f, "malformed response: {what}"),
        }
    }
}

impl std::error::Error for ReseedError {}

impl From<io::Error> for ReseedError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Su3Error> for ReseedError {
    fn from(error: Su3Error) -> Self {
        Self::Su3(error)
    }
}

/// Будущее [`ReseedSource::fetch`].
pub type ReseedFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>, ReseedError>> + Send + 'a>>;

/// Источник SU3: HTTPS-клиент или подделка в тестах.
pub trait ReseedSource: Send + Sync {
    /// Скачивает SU3 по `url`.
    fn fetch<'a>(&'a self, url: &'a str, follow_redirect: bool) -> ReseedFuture<'a>;
}

/// Приёмник `RouterInfo` из reseed'а.
///
/// В i2pd — `netdb.AddRouterInfo (buf, len)` плюс обход
/// `VisitRouterInfos`/`ClearRouterInfos`. Шов нужен, чтобы разбор и
/// подсчёт можно было тестировать без сети и времени.
pub trait ReseedTarget: Send {
    /// `NetDb::AddRouterInfo (buf, len)` (`NetDb.cpp:306-348`):
    /// `true` — RI добавлен или обновлён.
    fn add_router_info(&mut self, bytes: &[u8], now_ms: u64) -> bool;

    /// Timestamp'ы всех RI в netDb — для проверки «слишком старых».
    fn router_timestamps(&self) -> Vec<u64>;

    /// Размер списка флудфиллов (`m_Floodfills.GetSize`).
    fn floodfill_count(&self) -> usize;

    /// `NetDb::ClearRouterInfos`.
    fn clear_router_infos(&mut self);
}

/// Сертификат reseed-сервера: CN издателя → RSA-модуль (512 байт).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReseedCertificate {
    /// CN из issuer (он же `signerID` в SU3).
    pub signer_id: String,
    /// RSA-модуль `n`, big-endian, дополнен слева до 512 байт
    /// (`bn2buf (n, value, 512)`, `Reseed.cpp:568`).
    pub modulus: Vec<u8>,
}

/// Длина RSA-модуля reseed-сертификата (4096 бит).
pub const RESEED_RSA_MODULUS_LEN: usize = 512;

/// Загруженные сертификаты: `signerID` → модуль.
pub type ReseedCertificates = HashMap<String, Vec<u8>>;

/// Ошибка разбора PEM-сертификата.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateError {
    /// PEM не разобрался.
    Pem,
    /// DER сертификата не разобрался.
    X509,
    /// Нет CN в issuer (`Reseed.cpp:571-573`).
    MissingCommonName,
    /// Публичный ключ не RSA или его не удалось извлечь.
    NotRsa,
    /// Модуль длиннее [`RESEED_RSA_MODULUS_LEN`] — i2pd в этом случае
    /// пишет за границу буфера; мы отвергаем.
    ModulusTooLong,
}

impl fmt::Display for CertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pem => f.write_str("can't parse PEM"),
            Self::X509 => f.write_str("can't parse X.509 certificate"),
            Self::MissingCommonName => f.write_str("can't find CN field"),
            Self::NotRsa => f.write_str("can't extract RSA key"),
            Self::ModulusTooLong => f.write_str("RSA modulus is longer than 4096 bits"),
        }
    }
}

impl std::error::Error for CertificateError {}

/// Разбирает PEM-сертификат в [`ReseedCertificate`].
///
/// Повторяет `Reseeder::LoadCertificate` (`Reseed.cpp:536-589`):
/// берётся CN **издателя** и модуль `n` публичного ключа; экспонента
/// игнорируется (i2pd подставляет `e = 65537`).
///
/// # Errors
///
/// [`CertificateError`].
pub fn parse_certificate_pem(pem: &[u8]) -> Result<ReseedCertificate, CertificateError> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(pem).map_err(|_| CertificateError::Pem)?;
    let (_, certificate) =
        x509_parser::parse_x509_certificate(&pem.contents).map_err(|_| CertificateError::X509)?;

    let signer_id = certificate
        .tbs_certificate
        .issuer()
        .iter_attributes()
        .find(|attr| attr.attr_type().to_id_string() == "2.5.4.3")
        .and_then(|attr| attr.as_str().ok())
        .ok_or(CertificateError::MissingCommonName)?
        .to_owned();

    let key = certificate
        .public_key()
        .parsed()
        .map_err(|_| CertificateError::NotRsa)?;
    let x509_parser::public_key::PublicKey::RSA(rsa) = key else {
        return Err(CertificateError::NotRsa);
    };
    let modulus = rsa.modulus;
    // ASN.1 INTEGER может иметь ведущий нулевой байт.
    let modulus = modulus
        .iter()
        .position(|&b| b != 0)
        .map_or(&[][..], |start| &modulus[start..]);
    if modulus.len() > RESEED_RSA_MODULUS_LEN {
        return Err(CertificateError::ModulusTooLong);
    }
    let mut value = vec![0u8; RESEED_RSA_MODULUS_LEN];
    value[RESEED_RSA_MODULUS_LEN - modulus.len()..].copy_from_slice(modulus);

    Ok(ReseedCertificate {
        signer_id,
        modulus: value,
    })
}

/// Загружает все `.crt` из каталога `certificates/reseed`
/// (`Reseeder::LoadCertificates`, `Reseed.cpp:591-620`).
///
/// Каталог читается через `std::fs` — вызывается один раз при
/// старте; в тестах используется [`parse_certificate_pem`] напрямую.
///
/// # Errors
///
/// Ошибка чтения каталога.
pub fn load_certificates(dir: &std::path::Path) -> io::Result<ReseedCertificates> {
    let mut keys = ReseedCertificates::new();
    let mut loaded = 0usize;
    for entry in std::fs::read_dir(dir)? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "crt") {
            continue;
        }
        match std::fs::read(&path) {
            Ok(bytes) => match parse_certificate_pem(&bytes) {
                Ok(certificate) => {
                    keys.insert(certificate.signer_id, certificate.modulus);
                    loaded += 1;
                }
                Err(error) => warn!(
                    path = %path.display(),
                    %error,
                    "load_certificates: сертификат пропущен"
                ),
            },
            Err(error) => warn!(
                path = %path.display(),
                %error,
                "load_certificates: не читается"
            ),
        }
    }
    info!(loaded, dir = %dir.display(), "load_certificates: сертификаты загружены");
    Ok(keys)
}

/// Результат одной попытки reseed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReseedReport {
    /// Сколько `RouterInfo` принято.
    pub added: usize,
    /// Сколько файлов было в ZIP (включая отвергнутые).
    pub files: usize,
    /// netDb очищен из-за того, что большинство RI устарели.
    pub cleared: bool,
    /// Причина остановки разбора ZIP.
    pub zip_stop: Option<ZipStop>,
}

/// Проверяет подпись SU3 по таблице сертификатов.
///
/// Повторяет ветку `Reseed.cpp:262-320`: сертификат ищется по
/// `signerID`, поддерживается только `RSA-SHA512-4096` и
/// `signatureLength >= 64`.
#[must_use]
pub fn verify_su3(su3: &Su3<'_>, certificates: &ReseedCertificates) -> bool {
    let Ok(signer_id) = std::str::from_utf8(su3.signer_id) else {
        warn!("verify_su3: signerID не UTF-8");
        return false;
    };
    let Some(modulus) = certificates.get(signer_id) else {
        warn!(signer_id, "verify_su3: сертификат не загружен");
        return false;
    };
    if su3.verify_rsa_sha512(modulus) {
        true
    } else {
        warn!(signer_id, "verify_su3: подпись SU3 не прошла проверку");
        false
    }
}

/// Разбирает SU3 и складывает `RouterInfo` в `target`
/// (`Reseeder::ProcessSU3Stream`).
///
/// `verify` — `reseed.verify`; `certificates` используется только при
/// проверке. `now_ms` — время для [`ReseedTarget::add_router_info`].
#[must_use]
pub fn process_su3(
    data: &[u8],
    verify: bool,
    certificates: &ReseedCertificates,
    target: &mut dyn ReseedTarget,
    now_ms: u64,
) -> ReseedReport {
    let su3 = match su3::parse(data) {
        Ok(su3) => su3,
        Err(error) => {
            error!(%error, "process_su3: SU3 не разобран");
            return ReseedReport::default();
        }
    };
    if verify {
        if su3.signature_type != su3::SU3_SIGNATURE_TYPE.as_u16()
            || su3.signature.len() < su3::SHA512_DIGEST_LENGTH
        {
            warn!(
                signature_type = su3.signature_type,
                "process_su3: тип подписи не поддерживается"
            );
        }
        if !verify_su3(&su3, certificates) {
            error!("process_su3: проверка SU3 не прошла");
            return ReseedReport::default();
        }
    }
    process_zip(su3.content, su3.content_length, target, now_ms)
}

/// Разбирает ZIP-поток и складывает `RouterInfo` в `target`
/// (`Reseeder::ProcessZIPStream`).
#[must_use]
pub fn process_zip(
    data: &[u8],
    content_length: u64,
    target: &mut dyn ReseedTarget,
    now_ms: u64,
) -> ReseedReport {
    let archive = reseed_zip::parse_zip_stream(data, content_length);
    let ZipArchive {
        files,
        rejects,
        stop,
    } = archive;
    for reject in &rejects {
        debug!(
            name = %String::from_utf8_lossy(&reject.name),
            reason = ?reject.reason,
            "process_zip: файл пропущен"
        );
    }
    if stop != ZipStop::EndOfContent && stop != ZipStop::CentralDirectory {
        warn!(stop = %stop, "process_zip: разбор ZIP остановлен");
    }
    let files_total = files.len() + rejects.len();
    let mut added = 0usize;
    for file in &files {
        if target.add_router_info(&file.data, now_ms) {
            added += 1;
        }
    }
    let cleared = if added == 0 {
        false
    } else {
        maybe_clear_outdated_netdb(target, added, now_ms)
    };
    ReseedReport {
        added: if cleared { 0 } else { added },
        files: files_total,
        cleared,
        zip_stop: Some(stop),
    }
}

/// Если больше половины принятых файлов оказались старше
/// [`RESEED_OUTDATED_TIMEOUT`], i2pd очищает netDb целиком
/// (`Reseed.cpp:494-512`). `num_files` — сколько RI реально добавлено.
fn maybe_clear_outdated_netdb(
    target: &mut dyn ReseedTarget,
    num_files: usize,
    now_ms: u64,
) -> bool {
    let limit = u64::try_from(RESEED_OUTDATED_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    let mut num_outdated = 0usize;
    for timestamp in target.router_timestamps() {
        if now_ms > timestamp.saturating_add(limit) {
            error!(
                timestamp,
                hours = now_ms.saturating_sub(timestamp) / 1000 / 3600,
                "maybe_clear_outdated_netdb: RouterInfo устарел"
            );
            num_outdated += 1;
        }
    }
    if should_clear_netdb(num_outdated, num_files) {
        error!(
            outdated = num_outdated,
            num_files, "maybe_clear_outdated_netdb: Mammoth's shit — netDb будет очищен"
        );
        target.clear_router_infos();
        true
    } else {
        false
    }
}

/// Чистая проверка «больше половины устарели».
///
/// Вынесена для тестов и фаззера: `num_outdated > num_files / 2`.
#[must_use]
pub const fn should_clear_netdb(num_outdated: usize, num_files: usize) -> bool {
    num_outdated > num_files / 2
}

/// Читает локальный файл для `reseed.file`/`reseed.zipfile`.
///
/// # Errors
///
/// Ошибка чтения файла.
pub fn read_reseed_file(path: &str) -> Result<Vec<u8>, ReseedError> {
    std::fs::read(path).map_err(ReseedError::Io)
}

/// Одна попытка reseed: SU3-файл/URL, ZIP-файл или серверы
/// (`Reseeder::Bootstrap`, `Reseed.cpp:55-97`).
///
/// Возвращает [`ReseedReport`]; `added == 0` — неудача.
pub async fn bootstrap(
    options: &ReseedOptions,
    certificates: &ReseedCertificates,
    source: &dyn ReseedSource,
    target: &mut dyn ReseedTarget,
    clock: &dyn Clock,
) -> ReseedReport {
    if !options.file.is_empty() {
        let report = if options.file.starts_with("https://") {
            match fetch_su3(source, &options.file, options).await {
                Ok(data) => {
                    process_su3(&data, options.verify, certificates, target, clock.now_ms())
                }
                Err(error) => {
                    warn!(url = %options.file, %error, "bootstrap: SU3 не скачан");
                    ReseedReport::default()
                }
            }
        } else {
            match read_reseed_file(&options.file) {
                Ok(data) => {
                    process_su3(&data, options.verify, certificates, target, clock.now_ms())
                }
                Err(error) => {
                    error!(path = %options.file, %error, "bootstrap: SU3 не прочитан");
                    ReseedReport::default()
                }
            }
        };
        if report.added == 0 {
            warn!(file = %options.file, "bootstrap: reseed из SU3 не удался");
        }
        return report;
    }
    if !options.zipfile.is_empty() {
        let report = match read_reseed_file(&options.zipfile) {
            Ok(data) => {
                let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
                process_zip(&data, len, target, clock.now_ms())
            }
            Err(error) => {
                error!(path = %options.zipfile, %error, "bootstrap: ZIP не прочитан");
                ReseedReport::default()
            }
        };
        if report.added == 0 {
            warn!(file = %options.zipfile, "bootstrap: reseed из ZIP не удался");
        }
        return report;
    }
    reseed_from_servers(options, certificates, source, target, clock).await
}

/// Опрос reseed-серверов с повторами (`Reseeder::Bootstrap` +
/// `ReseedFromServers`, `Reseed.cpp:106-165`).
async fn reseed_from_servers(
    options: &ReseedOptions,
    certificates: &ReseedCertificates,
    source: &dyn ReseedSource,
    target: &mut dyn ReseedTarget,
    clock: &dyn Clock,
) -> ReseedReport {
    if options.urls.is_empty() {
        warn!("reseed_from_servers: reseed-серверы не заданы");
        return ReseedReport::default();
    }
    let start = Instant::now();
    loop {
        let report = one_round(options, certificates, source, target, clock).await;
        if report.added > 0 {
            return report;
        }
        if start.elapsed() >= RESEED_GIVEUP_TIMEOUT {
            warn!("reseed_from_servers: серверы не ответили, сдаёмся");
            return ReseedReport::default();
        }
        warn!(
            wait = RESEED_WAITING_INTERVAL.as_secs(),
            "reseed_from_servers: неудача, ждём"
        );
        tokio::time::sleep(RESEED_WAITING_INTERVAL).await;
    }
}

/// Один проход по случайно выбранным серверам
/// (`Reseeder::ReseedFromServers`).
async fn one_round(
    options: &ReseedOptions,
    certificates: &ReseedCertificates,
    source: &dyn ReseedSource,
    target: &mut dyn ReseedTarget,
    clock: &dyn Clock,
) -> ReseedReport {
    let mut hosts = options.urls.clone();
    let attempts = hosts.len().min(MAX_NUM_RESEED_ATTEMPTS);
    for _ in 0..attempts {
        if hosts.is_empty() {
            break;
        }
        let index = rand::random_range(0..hosts.len());
        let mut url = hosts.remove(index);
        if !url.ends_with('/') {
            url.push('/');
        }
        url.push_str("i2pseeds.su3");
        match fetch_su3(source, &url, options).await {
            Ok(data) => {
                let report =
                    process_su3(&data, options.verify, certificates, target, clock.now_ms());
                if report.added > 0 {
                    return report;
                }
            }
            Err(error) => warn!(%url, %error, "one_round: SU3 не скачан"),
        }
    }
    ReseedReport::default()
}

/// Скачивает SU3 у источника, приводя ошибки к [`ReseedError`].
async fn fetch_su3(
    source: &dyn ReseedSource,
    url: &str,
    options: &ReseedOptions,
) -> Result<Vec<u8>, ReseedError> {
    debug!(%url, "fetch_su3: запрашиваем SU3");
    let data = tokio::time::timeout(
        RESEED_EXCHANGE_TIMEOUT,
        source.fetch(url, options.follow_redirect),
    )
    .await
    .map_err(|_| ReseedError::Timeout)??;
    debug!(%url, bytes = data.len(), "fetch_su3: получен SU3");
    Ok(data)
}

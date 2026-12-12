//! Источник SU3 для reseed'а: HTTPS и Yggdrasil (`YggdrasilRequest`).
//!
//! Повторяет `Reseeder::HttpsRequest`/`Reseeder::ReseedRequest`/
//! `Reseeder::YggdrasilRequest` (`libi2pd/Reseed.cpp:623-895`).
//!
//! HTTPS:
//!
//! - TLS **без проверки сертификата** (`ctx.set_verify_mode
//!   (verify_none)`, `Reseed.cpp:630`) — серверы reseed'а подписаны
//!   самоподписанными сертификатами, а подлинность SU3 проверяется
//!   отдельно по `certificates/reseed/*.crt`;
//! - `GET` с полным URL в request-target, `Host` без порта,
//!   `User-Agent: Wget/1.11.4`;
//! - редиректы 301/302/307 только при `reseed.followredirect`, не
//!   больше [`RESEED_MAX_NUM_REDIRECTS`];
//! - таймауты [`RESEED_CONNECT_TIMEOUT`] на коннект и
//!   [`RESEED_EXCHANGE_TIMEOUT`] на обмен;
//! - прямой коннект перебирает DNS-ответ, пропуская адреса чужих
//!   семейств: v4 — только при `SupportsV4`, обычный v6 — при
//!   `SupportsV6`, `0200::/7` — при `SupportsMesh`
//!   ([`ReseedSupport`], `Reseed.cpp:735-744`).
//!
//! Yggdrasil:
//!
//! - plain HTTP без TLS и без `reseed.proxy`; порт по умолчанию 80;
//! - DNS-ответ перебирается целиком, подходит только адрес из
//!   `0200::/7` (`IsYggdrasilAddress`) при включённом mesh
//!   (`SupportsMesh`), иначе — ошибка соединения;
//! - таймаут коннекта `2 * RESEED_CONNECT_TIMEOUT` (`Reseed.cpp:865`);
//! - тот же `GET` через [`crate::reseed_http::build_get_request`].
//!
//! `reseed.proxy` повторяет `Reseed.cpp:663-720`: TCP до прокси
//! (только первый адрес из DNS-ответа, как `*it.begin ()`), затем
//! `CONNECT` для `http://` или SOCKS5 без авторизации для `socks://`,
//! затем тот же TLS поверх туннеля. Разбор URL и рукопожатие — в
//! [`crate::reseed_proxy`].
//!
//! Начальный способ связи задаёт вызывающий (`ReseedFromSU3Url(url,
//! isHttps)`): HTTPS-список `reseed.urls` всегда идёт через TLS, а
//! `reseed.yggurls` — через Yggdrasil, даже если схема в URL другая.
//! Редирект выбирает способ по префиксу `Location`
//! (`Reseed.cpp:824-827`), поэтому HTTPS ↔ Yggdrasil переключается
//! так же, как в i2pd.

use super::{
    RESEED_CONNECT_TIMEOUT, RESEED_EXCHANGE_TIMEOUT, RESEED_MAX_NUM_REDIRECTS, ReseedError,
    ReseedFuture, ReseedSource, ReseedSupport,
};
use crate::http::{self, HeaderMap, StatusCode};
use crate::net_util::is_yggdrasil_address;
use crate::reseed_http::{HttpResponse, ResponseParser, bare_host, build_get_request};
use crate::reseed_proxy::{self, HandshakeError, ProxyScheme, ProxyUrl};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use url::Url;

/// Клиент reseed'а: HTTPS и plain HTTP через Yggdrasil.
///
/// Создаётся один раз и переиспользуется для всех запросов (как
/// `Reseeder` в i2pd держит один объект на оба способа).
pub struct ReseedClient {
    config: Arc<rustls::ClientConfig>,
    /// `reseed.proxy`; `None` — прямое соединение. Прокси используется
    /// только для HTTPS (`Reseed.cpp:663-720`).
    proxy: Option<ProxyUrl>,
    /// `SupportsV4 ()`/`SupportsV6 ()`/`SupportsMesh ()`: фильтр
    /// DNS-ответа при прямом соединении (`Reseed.cpp:735-744`) и гейт
    /// Yggdrasil-серверов (`Reseed.cpp:862-864`).
    support: ReseedSupport,
}

impl Default for ReseedClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ReseedClient {
    /// Создаёт клиент без прокси; поддерживаются v4, v6 и mesh (как
    /// будто роутер слушает всё).
    ///
    /// # Panics
    ///
    /// Паникует, если провайдер `ring` не знает ни одной версии TLS —
    /// это невозможно при собранном `ring`, но `rustls` возвращает
    /// `Result`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_proxy(
            None,
            ReseedSupport {
                v4: true,
                v6: true,
                mesh: true,
            },
        )
    }

    /// Клиент с `reseed.proxy` (`None` — напрямую) и поддержкой
    /// адресных семейств [`ReseedSupport`].
    ///
    /// Сертификат TLS-сервера проверяется по-прежнему отдельно (никак),
    /// прокси видит только `CONNECT host:port`/SOCKS5-запрос. Yggdrasil
    /// идёт напрямую: i2pd не применяет `reseed.proxy` в
    /// `YggdrasilRequest` (`Reseed.cpp:837-895`).
    ///
    /// # Panics
    ///
    /// Как [`ReseedClient::new`]: только если `ring` не знает ни одной
    /// версии TLS.
    #[must_use]
    pub fn with_proxy(proxy: Option<ProxyUrl>, support: ReseedSupport) -> Self {
        // ring — единственный провайдер в зависимостях; PQ-алгоритмы
        // для reseed-серверов не нужны (TLS-проверка отключена).
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .expect("ring поддерживает TLS 1.2/1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification { provider }))
            .with_no_client_auth();
        Self {
            config: Arc::new(config),
            proxy,
            support,
        }
    }

    /// Скачивает SU3, следуя редиректам.
    ///
    /// `secure` — выбранный вызывающим способ (`isHttps` в
    /// `ReseedFromSU3Url`); схема из URL его не переопределяет.
    async fn fetch_inner(
        &self,
        url: &str,
        secure: bool,
        follow_redirect: bool,
        num_redirects: usize,
    ) -> Result<Vec<u8>, ReseedError> {
        if secure {
            self.https_request(url, follow_redirect, num_redirects)
                .await
        } else {
            self.yggdrasil_request(url, follow_redirect, num_redirects)
                .await
        }
    }

    /// `Reseeder::HttpsRequest` (`Reseed.cpp:623-835`).
    async fn https_request(
        &self,
        url: &str,
        follow_redirect: bool,
        num_redirects: usize,
    ) -> Result<Vec<u8>, ReseedError> {
        let parsed = Url::parse(url).map_err(|error| ReseedError::Url(error.to_string()))?;
        let host = bare_host(&parsed).ok_or_else(|| ReseedError::Url(url.to_owned()))?;
        let port = parsed.port().unwrap_or(443);

        let tcp = match &self.proxy {
            Some(proxy) => connect_via_proxy(proxy, &host, port).await?,
            None => connect(&host, port, self.support).await?,
        };
        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| ReseedError::Url(format!("bad server name {host}")))?;
        let connector = TlsConnector::from(Arc::clone(&self.config));
        let mut stream =
            tokio::time::timeout(RESEED_EXCHANGE_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| ReseedError::Timeout)?
                .map_err(|error| ReseedError::Tls(error.to_string()))?;
        debug!(host, port, "https: TLS установлен");

        let request = build_get_request(&parsed, url, "https", 443);
        tokio::time::timeout(RESEED_EXCHANGE_TIMEOUT, stream.write_all(&request))
            .await
            .map_err(|_| ReseedError::Timeout)??;
        stream.flush().await?;

        let response = read_response(&mut stream).await?;
        debug!(
            host,
            port,
            status = response.status.as_u16(),
            bytes = response.body.len(),
            "https: ответ получен"
        );
        self.finish(response, url, follow_redirect, num_redirects)
            .await
    }

    /// `Reseeder::YggdrasilRequest` (`Reseed.cpp:837-895`).
    ///
    /// URL принудительно `http`, порт по умолчанию 80; DNS-ответ
    /// перебирается целиком, подключаемся только к `0200::/7` при
    /// включённом mesh. Прокси не используется.
    async fn yggdrasil_request(
        &self,
        url: &str,
        follow_redirect: bool,
        num_redirects: usize,
    ) -> Result<Vec<u8>, ReseedError> {
        if !self.support.mesh {
            return Err(ReseedError::Unsupported(
                "reseed via Yggdrasil without mesh",
            ));
        }
        let parsed = Url::parse(url).map_err(|error| ReseedError::Url(error.to_string()))?;
        let host = bare_host(&parsed).ok_or_else(|| ReseedError::Url(url.to_owned()))?;
        let port = parsed.port().unwrap_or(80);

        let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(ReseedError::Io)?
            .collect();
        let mut connected = None;
        for address in addresses {
            if !is_yggdrasil_address(address.ip()) {
                continue;
            }
            debug!(%address, "yggdrasil: пробуем адрес");
            match tokio::time::timeout(2 * RESEED_CONNECT_TIMEOUT, TcpStream::connect(address))
                .await
            {
                Ok(Ok(stream)) => {
                    connected = Some(stream);
                    break;
                }
                Ok(Err(error)) => warn!(%address, %error, "yggdrasil: подключиться не удалось"),
                Err(_) => warn!(%address, "yggdrasil: таймаут подключения"),
            }
        }
        let Some(mut stream) = connected else {
            warn!(host, port, "yggdrasil: нет Yggdrasil-адреса");
            return Err(ReseedError::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "no Yggdrasil address",
            )));
        };
        debug!(host, port, "yggdrasil: подключено");

        let request = build_get_request(&parsed, url, "http", 80);
        tokio::time::timeout(RESEED_EXCHANGE_TIMEOUT, stream.write_all(&request))
            .await
            .map_err(|_| ReseedError::Timeout)??;
        stream.flush().await?;

        let response = read_response(&mut stream).await?;
        debug!(
            host,
            port,
            status = response.status.as_u16(),
            bytes = response.body.len(),
            "yggdrasil: ответ получен"
        );
        self.finish(response, url, follow_redirect, num_redirects)
            .await
    }

    /// Общий хвост `ReseedRequest`: 200 или редирект
    /// (`Reseed.cpp:797-835`).
    async fn finish(
        &self,
        response: HttpResponse,
        url: &str,
        follow_redirect: bool,
        num_redirects: usize,
    ) -> Result<Vec<u8>, ReseedError> {
        let HttpResponse {
            status,
            headers,
            body,
        } = response;
        if status == StatusCode::OK {
            return Ok(body);
        }
        if matches!(status.as_u16(), 301 | 302 | 307) && follow_redirect {
            let location = redirect_location(&headers)
                .ok_or(ReseedError::MalformedResponse("redirect without Location"))?;
            if num_redirects >= RESEED_MAX_NUM_REDIRECTS {
                return Err(ReseedError::TooManyRedirects);
            }
            // i2pd: `isHttps = location.starts_with ("https://")`
            // (`Reseed.cpp:825-827`).
            let secure = location.starts_with("https://");
            debug!(location, secure, "reseed: следуем редиректу");
            return Box::pin(self.fetch_inner(
                location,
                secure,
                follow_redirect,
                num_redirects + 1,
            ))
            .await;
        }
        Err(ReseedError::Http {
            status: status.as_u16(),
            uri: url.to_owned(),
        })
    }
}

/// `Location` из ответа редиректа.
fn redirect_location(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(http::HeaderName::from_static("location"))
        .and_then(|value| value.to_str().ok())
}

impl ReseedSource for ReseedClient {
    fn fetch<'a>(&'a self, url: &'a str, secure: bool, follow_redirect: bool) -> ReseedFuture<'a> {
        Box::pin(async move { self.fetch_inner(url, secure, follow_redirect, 0).await })
    }
}

/// Подключается к первому рабочему адресу поддерживаемого семейства.
///
/// Как `HttpsRequest` в i2pd (`Reseed.cpp:735-744`): адреса вне
/// [`ReseedSupport`] пропускаются, unspecified отбрасывается.
async fn connect(host: &str, port: u16, support: ReseedSupport) -> Result<TcpStream, ReseedError> {
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(ReseedError::Io)?
        .collect();
    let mut supported = 0_usize;
    for address in addresses {
        if !support.supports(address.ip()) {
            debug!(%address, "https: семейство адресов не поддержано");
            continue;
        }
        supported += 1;
        match tokio::time::timeout(RESEED_CONNECT_TIMEOUT, TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => {
                warn!(%address, %error, "https: подключиться не удалось");
            }
            Err(_) => {
                warn!(%address, "https: таймаут подключения");
            }
        }
    }
    if supported == 0 {
        return Err(ReseedError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "no supported addresses",
        )));
    }
    Err(ReseedError::Io(io::Error::new(
        io::ErrorKind::TimedOut,
        "all addresses failed",
    )))
}

/// Подключается к прокси и пробивает туннель до `host:port`.
///
/// i2pd резолвит прокси и подключается только к первому адресу
/// (`Reseed.cpp:665-676`), а не перебирает весь DNS-ответ — здесь так
/// же, иначе на двух A-записях мы могли бы уйти не в тот прокси.
async fn connect_via_proxy(
    proxy: &ProxyUrl,
    host: &str,
    port: u16,
) -> Result<TcpStream, ReseedError> {
    let mut stream = connect_first(&proxy.host, proxy.port).await?;
    debug!(
        proxy = %proxy.host,
        proxy_port = proxy.port,
        %host,
        port,
        scheme = %proxy.scheme,
        "reseed: подключаемся через прокси"
    );
    match proxy.scheme {
        ProxyScheme::Http => reseed_proxy::http_connect(
            &mut stream,
            host,
            port,
            &proxy.user,
            &proxy.pass,
            RESEED_EXCHANGE_TIMEOUT,
        )
        .await
        .map_err(handshake_error)?,
        ProxyScheme::Socks => {
            reseed_proxy::socks5_connect(&mut stream, host, port, RESEED_EXCHANGE_TIMEOUT)
                .await
                .map_err(handshake_error)?;
        }
    }
    Ok(stream)
}

/// Ошибка рукопожатия с прокси → ошибка reseed'а.
fn handshake_error(error: HandshakeError) -> ReseedError {
    match error {
        HandshakeError::Io(error) => ReseedError::Io(error),
        HandshakeError::Timeout => ReseedError::Timeout,
        HandshakeError::Malformed(reason) => ReseedError::MalformedResponse(reason),
        HandshakeError::NameTooLong => {
            ReseedError::Url("proxy target name is too long for SOCKS5".to_owned())
        }
        HandshakeError::Rejected(status) => ReseedError::Http {
            status,
            uri: "reseed via http proxy".to_owned(),
        },
    }
}

/// Первый адрес из DNS-ответа (как `*it.begin ()` в i2pd).
async fn connect_first(host: &str, port: u16) -> Result<TcpStream, ReseedError> {
    let address = tokio::net::lookup_host((host, port))
        .await
        .map_err(ReseedError::Io)?
        .next()
        .ok_or_else(|| ReseedError::Io(io::Error::new(io::ErrorKind::NotFound, "no addresses")))?;
    tokio::time::timeout(RESEED_CONNECT_TIMEOUT, TcpStream::connect(address))
        .await
        .map_err(|_| ReseedError::Timeout)?
        .map_err(ReseedError::Io)
}

/// Читает ответ целиком.
///
/// Framing тела (`Content-Length`/chunked/EOF) решает
/// [`ResponseParser`]; здесь только чтение сокета и таймаут. Работает
/// и с TLS-потоком, и с plain TCP Yggdrasil.
async fn read_response<S: AsyncRead + Unpin>(stream: &mut S) -> Result<HttpResponse, ReseedError> {
    let mut parser = ResponseParser::new();
    let mut chunk = [0u8; 8192];
    loop {
        let read = tokio::time::timeout(RESEED_EXCHANGE_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| ReseedError::Timeout)??;
        if read == 0 {
            return parser.finish();
        }
        if let Some(response) = parser.feed(&chunk[..read])? {
            return Ok(response);
        }
    }
}

/// Верификатор, который принимает любой сертификат.
///
/// Аналог `ctx.set_verify_mode (verify_none)` в i2pd
/// (`Reseed.cpp:630`): подлинность содержимого SU3 проверяется
/// отдельной RSA-подписью.
#[derive(Debug)]
struct NoCertificateVerification {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

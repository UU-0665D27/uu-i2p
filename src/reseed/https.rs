//! HTTPS-источник SU3 для reseed'а.
//!
//! Повторяет `Reseeder::HttpsRequest`/`Reseeder::ReseedRequest`
//! (`libi2pd/Reseed.cpp:623-835`):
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
//!   [`RESEED_EXCHANGE_TIMEOUT`] на обмен.
//!
//! `reseed.proxy` повторяет `Reseed.cpp:663-720`: TCP до прокси
//! (только первый адрес из DNS-ответа, как `*it.begin ()`), затем
//! `CONNECT` для `http://` или SOCKS5 без авторизации для `socks://`,
//! затем тот же TLS поверх туннеля. Разбор URL и рукопожатие — в
//! [`crate::reseed_proxy`].
//!
//! Yggdrasil (`YggdrasilRequest`) не поддержан, а редирект на
//! `http://` здесь — ошибка, а не тихая подмена.

use super::{
    RESEED_CONNECT_TIMEOUT, RESEED_EXCHANGE_TIMEOUT, RESEED_MAX_NUM_REDIRECTS, RESEED_USER_AGENT,
    ReseedError, ReseedFuture, ReseedSource,
};
use crate::http::{self, StatusCode};
use crate::reseed_http::{HttpResponse, ResponseParser};
use crate::reseed_proxy::{self, HandshakeError, ProxyScheme, ProxyUrl};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, warn};
use url::Url;

/// HTTPS-клиент reseed'а.
///
/// Создаётся один раз и переиспользуется для всех запросов (как
/// `Reseeder::HttpsRequest` поднимает свой `ssl::context` на запрос, но
/// у нас нет причин пересобирать провайдер).
pub struct HttpsReseedSource {
    config: Arc<rustls::ClientConfig>,
    /// `reseed.proxy`; `None` — прямое соединение.
    proxy: Option<ProxyUrl>,
}

impl Default for HttpsReseedSource {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpsReseedSource {
    /// Создаёт клиент с отключённой проверкой сертификата и прямым
    /// соединением (без прокси).
    ///
    /// # Panics
    ///
    /// Паникует, если провайдер `ring` не знает ни одной версии TLS —
    /// это невозможно при собранном `ring`, но `rustls` возвращает
    /// `Result`.
    #[must_use]
    pub fn new() -> Self {
        Self::with_proxy(None)
    }

    /// То же, но через `reseed.proxy` (`None` — напрямую).
    ///
    /// Сертификат TLS-сервера проверяется по-прежнему отдельно (никак),
    /// прокси видит только `CONNECT host:port`/SOCKS5-запрос.
    ///
    /// # Panics
    ///
    /// Как [`HttpsReseedSource::new`]: только если `ring` не знает ни
    /// одной версии TLS.
    #[must_use]
    pub fn with_proxy(proxy: Option<ProxyUrl>) -> Self {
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
        }
    }

    /// Скачивает SU3, следуя редиректам.
    async fn fetch_inner(
        &self,
        url: &str,
        follow_redirect: bool,
        num_redirects: usize,
    ) -> Result<Vec<u8>, ReseedError> {
        let parsed = Url::parse(url).map_err(|error| ReseedError::Url(error.to_string()))?;
        if parsed.scheme() != "https" {
            return Err(ReseedError::Unsupported(
                "reseed по http/yggdrasil (нет транспорта Yggdrasil)",
            ));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| ReseedError::Url(url.to_owned()))?
            .to_owned();
        let port = parsed.port().unwrap_or(443);

        let tcp = match &self.proxy {
            Some(proxy) => connect_via_proxy(proxy, &host, port).await?,
            None => connect(&host, port).await?,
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

        let request = get_request(&parsed);
        tokio::time::timeout(RESEED_EXCHANGE_TIMEOUT, stream.write_all(&request))
            .await
            .map_err(|_| ReseedError::Timeout)??;
        stream.flush().await?;

        let response = read_response(&mut stream).await?;
        let status = response.status;
        let headers = response.headers;
        let body = response.body;
        debug!(
            host,
            port,
            status = status.as_u16(),
            bytes = body.len(),
            "https: ответ получен"
        );
        if status != StatusCode::OK {
            if matches!(status.as_u16(), 301 | 302 | 307) && follow_redirect {
                let location = headers
                    .get(http::HeaderName::from_static("location"))
                    .and_then(|value| value.to_str().ok())
                    .ok_or(ReseedError::MalformedResponse("redirect without Location"))?;
                if num_redirects >= RESEED_MAX_NUM_REDIRECTS {
                    return Err(ReseedError::TooManyRedirects);
                }
                if !location.starts_with("https://") {
                    return Err(ReseedError::Unsupported(
                        "редирект на http/yggdrasil при reseed",
                    ));
                }
                debug!(location, "https: следуем редиректу");
                return Box::pin(self.fetch_inner(location, follow_redirect, num_redirects + 1))
                    .await;
            }
            return Err(ReseedError::Http {
                status: status.as_u16(),
                uri: url.to_owned(),
            });
        }
        Ok(body)
    }
}

impl ReseedSource for HttpsReseedSource {
    fn fetch<'a>(&'a self, url: &'a str, follow_redirect: bool) -> ReseedFuture<'a> {
        Box::pin(async move { self.fetch_inner(url, follow_redirect, 0).await })
    }
}

/// Подключается к первому рабочему адресу из DNS-ответа.
async fn connect(host: &str, port: u16) -> Result<TcpStream, ReseedError> {
    let addresses: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(ReseedError::Io)?
        .collect();
    if addresses.is_empty() {
        return Err(ReseedError::Io(io::Error::new(
            io::ErrorKind::NotFound,
            "no addresses",
        )));
    }
    for address in addresses {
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

/// Сериализует `GET` как `ReseedRequest` (`Reseed.cpp:780-790`).
///
/// i2pd передаёт в request-target **полный URL** (`url.to_string()`),
/// а не path — повторяем это; `Host` — без порта.
fn get_request(url: &Url) -> Vec<u8> {
    let target = url.to_string();
    let host = url.host_str().unwrap_or_default();
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {RESEED_USER_AGENT}\r\n\r\n")
        .into_bytes()
}

/// Читает ответ целиком.
///
/// Framing тела (`Content-Length`/chunked/EOF) решает
/// [`ResponseParser`]; здесь только чтение сокета и таймаут.
async fn read_response(
    stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
) -> Result<HttpResponse, ReseedError> {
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

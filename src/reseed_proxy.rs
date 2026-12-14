//! Разбор `reseed.proxy` и рукопожатия HTTP CONNECT / SOCKS5.
//!
//! Повторяет `Reseeder::HttpsRequest` (`libi2pd/Reseed.cpp:623-720`) и
//! `Socks5.h`. Здесь только чистые функции: разбор URL прокси,
//! сборка запросов и проверка ответов. Сокеты и таймауты — в
//! [`crate::reseed::client`].
//!
//! ## Совместимость с i2pd
//!
//! Парсер намеренно повторяет `i2p::http::URL::parse`, а не `url::Url`:
//!
//! - схема — всё до `://`, иначе ошибка (i2pd считает пустую схему
//!   «Bad proxy url»);
//! - `user[:pass]@` — первая `:` до `@` отделяет пароль, остальное —
//!   пользователь; проценты не раскодируются;
//! - `[::1]:port` для IPv6;
//! - порт `0`/отсутствует заменяется на 80 (`http`) или 1080
//!   (`socks`);
//! - путь/query игнорируются;
//! - схемы кроме `http`/`socks` — ошибка.
//!
//! Одно намеренное отличие: `URL::parse` не проверяет хост, поэтому в
//! i2pd `reseed.proxy` с `\0`/`\r`/`\n`/пробелом в хосте уходит в
//! `getaddrinfo` (C-строка обрывается на `\0`) или в строку
//! `CONNECT ...` (`Reseed.cpp:665-677`). Мы такие хосты отвергаем
//! ([`ProxyError::BadHost`], [`http_connect_request`] возвращает
//! ошибку), а не повторяем баг: см. `notes/i2pd-bugs.md`, п. 31.
//!
//! HTTP CONNECT шлёт `HTTP/1.1` с `Host` и `Proxy-Authorization:
//! Basic ...` (только если задан пользователь или пароль) — как
//! `CreateBasicAuthorizationString` (`HTTP.cpp:662`). SOCKS5 — без
//! авторизации: i2pd её не поддерживает (`Reseed.cpp:707-712`:
//! `Socks5Handshake` без пары логин/пароль, только хост и порт).
//!
//! Рукопожатия ([`http_connect`], [`socks5_connect`]) не знают про
//! сокеты: они работают с любым `AsyncRead + AsyncWrite`, поэтому в
//! тестах вместо прокси подставляется `tokio::io::duplex`.

use std::fmt;
use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Порт HTTP-прокси по умолчанию (`Reseed.cpp:631`).
pub const DEFAULT_HTTP_PROXY_PORT: u16 = 80;

/// Порт SOCKS-прокси по умолчанию (`Reseed.cpp:633`).
pub const DEFAULT_SOCKS_PROXY_PORT: u16 = 1080;

/// Схема прокси.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyScheme {
    /// `http://` — CONNECT.
    Http,
    /// `socks://` — SOCKS5 без авторизации.
    Socks,
}

impl fmt::Display for ProxyScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Http => "http",
            Self::Socks => "socks",
        })
    }
}

/// Разобранный `reseed.proxy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyUrl {
    /// Схема.
    pub scheme: ProxyScheme,
    /// Хост (без скобок IPv6).
    pub host: String,
    /// Порт; `0` уже заменён на дефолт схемы.
    pub port: u16,
    /// Пользователь (пустая строка — нет авторизации).
    pub user: String,
    /// Пароль.
    pub pass: String,
}

/// Ошибка разбора прокси.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyError {
    /// Строка пуста.
    Empty,
    /// Нет `://` или схема не `http`/`socks`.
    UnsupportedScheme(String),
    /// Порт не число/переполнение.
    BadPort(String),
    /// Незакрытая `[` у IPv6.
    BadIpv6,
    /// Хост пуст или содержит CTL/пробел: такое имя нельзя ни резолвить,
    /// ни положить в строку `CONNECT` (i2pd этого не проверяет, см.
    /// `notes/i2pd-bugs.md`, п. 31).
    BadHost(String),
    /// Доменное имя в SOCKS5 длиннее 255 байт.
    NameTooLong,
}

impl fmt::Display for ProxyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("proxy url is empty"),
            Self::UnsupportedScheme(scheme) => {
                write!(
                    f,
                    "unsupported proxy scheme {scheme:?} (expected http/socks)"
                )
            }
            Self::BadPort(port) => write!(f, "bad proxy port {port:?}"),
            Self::BadIpv6 => f.write_str("bad IPv6 proxy host"),
            Self::BadHost(host) => write!(f, "bad proxy host {host:?}"),
            Self::NameTooLong => f.write_str("proxy target name is too long for SOCKS5"),
        }
    }
}

impl std::error::Error for ProxyError {}

/// Разбирает `reseed.proxy` как `i2p::http::URL`.
///
/// # Errors
///
/// См. [`ProxyError`].
pub fn parse_proxy(raw: &str) -> Result<ProxyUrl, ProxyError> {
    if raw.is_empty() {
        return Err(ProxyError::Empty);
    }
    let Some(scheme_end) = raw.find("://") else {
        return Err(ProxyError::UnsupportedScheme(String::new()));
    };
    let scheme = match &raw[..scheme_end] {
        "http" => ProxyScheme::Http,
        "socks" => ProxyScheme::Socks,
        other => return Err(ProxyError::UnsupportedScheme(other.to_owned())),
    };
    let mut rest = &raw[scheme_end + 3..];
    if rest.is_empty() {
        return Err(ProxyError::UnsupportedScheme(scheme.to_string()));
    }

    // `user[:pass]@` — до первого `/`.
    let slash = rest.find('/').unwrap_or(rest.len());
    let mut user = String::new();
    let mut pass = String::new();
    if let Some(at) = rest[..slash].find('@') {
        let userinfo = &rest[..at];
        if let Some(colon) = userinfo.find(':') {
            userinfo[..colon].clone_into(&mut user);
            userinfo[colon + 1..].clone_into(&mut pass);
        } else {
            userinfo.clone_into(&mut user);
        }
        rest = &rest[at + 1..];
    }
    if rest.is_empty() {
        return Err(ProxyError::UnsupportedScheme(scheme.to_string()));
    }

    let (host, port) = split_host_port(rest, scheme)?;
    validate_host(&host)?;
    Ok(ProxyUrl {
        scheme,
        host,
        port,
        user,
        pass,
    })
}

/// Проверяет хост, который пойдёт в DNS и/или в строку запроса.
///
/// Отличие от i2pd: `i2p::http::URL::parse` хост не проверяет, поэтому
/// `reseed.proxy` с `\0` обрывает C-строку в `getaddrinfo` (резолвится
/// не тот хост), а `\r\n`/пробел ломают строку `CONNECT` в
/// `HttpsRequest` (`Reseed.cpp:665-677`). Пустой хост тоже отвергаем:
/// с ним запрос заведомо нерабочий. См. `notes/i2pd-bugs.md`, п. 31.
///
/// # Errors
///
/// [`ProxyError::BadHost`], если хост пуст или содержит байт `<= ' '`
/// либо `DEL` (0x7f).
fn validate_host(host: &str) -> Result<(), ProxyError> {
    if host.is_empty() || host.bytes().any(|byte| byte <= b' ' || byte == 0x7f) {
        return Err(ProxyError::BadHost(host.to_owned()));
    }
    Ok(())
}

/// Делит `host[:port][/path]`, повторяя `URL::parse`.
fn split_host_port(rest: &str, scheme: ProxyScheme) -> Result<(String, u16), ProxyError> {
    let default_port = match scheme {
        ProxyScheme::Http => DEFAULT_HTTP_PROXY_PORT,
        ProxyScheme::Socks => DEFAULT_SOCKS_PROXY_PORT,
    };

    if let Some(rest) = rest.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return Err(ProxyError::BadIpv6);
        };
        let host = rest[..close].to_owned();
        let after = &rest[close + 1..];
        let port = if let Some(port_str) = after.strip_prefix(':') {
            let port_str = port_str.split('/').next().unwrap_or(port_str);
            parse_port(port_str, default_port)?
        } else {
            default_port
        };
        return Ok((host, port));
    }

    let colon = rest.find(':');
    let slash = rest.find('/');
    // `find_first_of(":/")`: что встретилось раньше — порт или путь.
    if let Some(colon) = colon.filter(|&colon| slash.is_none_or(|slash| colon < slash)) {
        let host = rest[..colon].to_owned();
        let port_str = &rest[colon + 1..];
        let port_str = port_str.split('/').next().unwrap_or(port_str);
        Ok((host, parse_port(port_str, default_port)?))
    } else if let Some(slash) = slash {
        Ok((rest[..slash].to_owned(), default_port))
    } else {
        Ok((rest.to_owned(), default_port))
    }
}

/// Порт `0` — дефолт схемы (i2pd: `!proxyUrl.port`).
fn parse_port(raw: &str, default_port: u16) -> Result<u16, ProxyError> {
    if raw.is_empty() {
        // i2pd `from_chars` на пустой строке даёт ошибку.
        return Err(ProxyError::BadPort(String::new()));
    }
    let port: u16 = raw
        .parse()
        .map_err(|_| ProxyError::BadPort(raw.to_owned()))?;
    Ok(if port == 0 { default_port } else { port })
}

/// `CONNECT host:port HTTP/1.1` для HTTP-прокси.
///
/// `target_host` — уже без скобок; IPv6 оборачивается в `[]`
/// (`Reseed.cpp:677`).
///
/// # Errors
///
/// [`ProxyError::BadHost`], если `target_host` пуст или содержит
/// CTL/пробел: такой хост разрывает строку запроса (инъекция заголовков
/// в i2pd, см. `notes/i2pd-bugs.md`, п. 31).
pub fn http_connect_request(
    target_host: &str,
    target_port: u16,
    user: &str,
    pass: &str,
) -> Result<Vec<u8>, ProxyError> {
    validate_host(target_host)?;
    let authority = if target_host.contains(':') {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = basic_authorization(user, pass) {
        request.push_str("Proxy-Authorization: ");
        request.push_str(&auth);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    Ok(request.into_bytes())
}

/// `Basic <base64(user:pass)>` или `None`, если оба пусты.
///
/// `CreateBasicAuthorizationString` (`HTTP.cpp:662`) не кодирует пустую
/// пару.
#[must_use]
pub fn basic_authorization(user: &str, pass: &str) -> Option<String> {
    if user.is_empty() && pass.is_empty() {
        return None;
    }
    Some(format!(
        "Basic {}",
        base64_encode(format!("{user}:{pass}").as_bytes())
    ))
}

/// Стандартный base64 с padding (`A-Za-z0-9+/`).
///
/// I2P-base64 из [`crate::base64`] не подходит: там алфавит `-~`
/// (`CreateBasicAuthorizationString` использует boost base64).
#[must_use]
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(ALPHABET[usize::from(b0 >> 2)] as char);
        out.push(ALPHABET[usize::from((b0 & 0x03) << 4 | b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[usize::from((b1 & 0x0f) << 2 | b2 >> 6)] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[usize::from(b2 & 0x3f)] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Приветствие SOCKS5: версия, один метод, «без авторизации».
#[must_use]
pub const fn socks5_greeting() -> [u8; 3] {
    [0x05, 0x01, 0x00]
}

/// `CONNECT host:port` для SOCKS5 (ATYP = доменное имя).
///
/// # Errors
///
/// [`ProxyError::NameTooLong`], если имя длиннее 255 байт
/// (`Socks5.h:165`).
pub fn socks5_connect_request(host: &str, port: u16) -> Result<Vec<u8>, ProxyError> {
    let name = host.as_bytes();
    if name.len() > 255 {
        return Err(ProxyError::NameTooLong);
    }
    let mut request = Vec::with_capacity(name.len() + 7);
    request.extend_from_slice(&[
        0x05,
        0x01,
        0x00,
        0x03,
        u8::try_from(name.len()).unwrap_or(255),
    ]);
    request.extend_from_slice(name);
    request.extend_from_slice(&port.to_be_bytes());
    Ok(request)
}

/// Проверяет ответ SOCKS5 на приветствие: `05 00`.
///
/// # Errors
///
/// `"socks5: bad method selection"`.
pub const fn check_socks5_method_reply(reply: [u8; 2]) -> Result<(), &'static str> {
    if reply[0] == 0x05 && reply[1] == 0x00 {
        Ok(())
    } else {
        Err("socks5: proxy rejected no-auth method")
    }
}

/// Сколько байт адреса/порта дочитать после 5-байтового заголовка
/// ответа `CONNECT` (`Socks5.h:44-57`).
///
/// # Errors
///
/// Ненулевой `REP`, неизвестный `ATYP` — `"socks5: ..."`.
pub fn socks5_reply_tail_len(header: [u8; 5]) -> Result<usize, &'static str> {
    if header[0] != 0x05 {
        return Err("socks5: bad reply version");
    }
    if header[1] != 0x00 {
        return Err("socks5: connect failed");
    }
    match header[3] {
        0x01 => Ok(6),                          // IPv4 + port
        0x04 => Ok(18),                         // IPv6 + port
        0x03 => Ok(usize::from(header[4]) + 2), // имя + port
        _ => Err("socks5: unknown address type"),
    }
}

/// Код статуса из блока заголовков HTTP-ответа на `CONNECT`.
///
/// Повторяет грамматику boost.beast, которой пользуется i2pd
/// (`http/detail/basic_parser.ipp`: `parse_version`, `parse_status`,
/// `parse_reason`):
///
/// ```text
/// status-line = HTTP-version SP status-code SP reason-phrase CRLF
/// HTTP-version = "HTTP/1.0" / "HTTP/1.1"
/// ```
///
/// То есть ровно одна версия (10 или 11), ровно один пробел, ровно три
/// цифры кода, ровно один пробел и `reason-phrase` из HTAB/SP/VCHAR/
/// obs-text (может быть пустой). Любое отклонение — ошибка, как
/// `error::bad_version`/`bad_status`/`bad_reason` у beast: i2pd считает
/// такой ответ сбоем чтения. Код возвращается как есть (`000` → 0),
/// решение «только 200» принимает [`http_connect`] — как
/// `proxyRes.get ().result () != status::ok` в `Reseed.cpp:697`.
///
/// # Errors
///
/// `"http proxy: ..."`.
pub fn http_connect_status(headers: &[u8]) -> Result<u16, &'static str> {
    let line_end = headers
        .windows(2)
        .position(|window| window == b"\r\n")
        .unwrap_or(headers.len());
    let line = &headers[..line_end];

    let rest = line
        .strip_prefix(b"HTTP/1.")
        .ok_or("http proxy: bad version")?;
    // `parse_version`: 10 или 11, иначе `bad_version`
    // (`if (version < 10 || version > 11)`).
    if !matches!(rest.first(), Some(b'0' | b'1')) {
        return Err("http proxy: bad version");
    }
    let rest = rest
        .get(1..)
        .and_then(|rest| rest.strip_prefix(b" "))
        .ok_or("http proxy: bad status line")?;

    // `parse_status`: три цифры и SP после них.
    let (code, rest) = rest
        .split_first_chunk::<3>()
        .ok_or("http proxy: bad status line")?;
    if !code.iter().all(u8::is_ascii_digit) {
        return Err("http proxy: bad status code");
    }
    let reason = rest
        .strip_prefix(b" ")
        .ok_or("http proxy: bad status code")?;

    // `parse_reason`/`parse_token_to_eol`: только HTAB, SP, VCHAR и
    // obs-text; управляющие символы и DEL — `bad_reason`.
    if reason
        .iter()
        .any(|&byte| (byte < b' ' && byte != b'\t') || byte == 0x7f)
    {
        return Err("http proxy: bad reason phrase");
    }

    Ok(
        u16::from(code[0] - b'0') * 100
            + u16::from(code[1] - b'0') * 10
            + u16::from(code[2] - b'0'),
    )
}

/// Конец блока заголовков (`\r\n\r\n`), включая его.
///
/// `None` — заголовки ещё не пришли целиком.
#[must_use]
pub fn headers_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

/// Ошибка рукопожатия с прокси.
#[derive(Debug)]
pub enum HandshakeError {
    /// Сокет закрылся/ошибка ввода-вывода.
    Io(io::Error),
    /// Не уложились в таймаут обмена.
    Timeout,
    /// Ответ прокси не разобрался.
    Malformed(&'static str),
    /// `HTTP CONNECT` вернул не 200.
    Rejected(u16),
    /// Имя для SOCKS5 длиннее 255 байт.
    NameTooLong,
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "proxy io error: {error}"),
            Self::Timeout => f.write_str("proxy handshake timed out"),
            Self::Malformed(reason) => write!(f, "{reason}"),
            Self::Rejected(status) => write!(f, "http proxy rejected CONNECT with {status}"),
            Self::NameTooLong => f.write_str("proxy target name is too long for SOCKS5"),
        }
    }
}

impl std::error::Error for HandshakeError {}

impl From<io::Error> for HandshakeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// `HTTP CONNECT host:port` и проверка ответа (`Reseed.cpp:676-702`).
///
/// Тело ответа у `CONNECT` отсутствует, поэтому читаем только блок
/// заголовков до `\r\n\r\n`.
///
/// # Errors
///
/// [`HandshakeError::Rejected`] — прокси ответил не 200;
/// [`HandshakeError::Malformed`] — ответ не разобрался или хост цели
/// нельзя положить в строку `CONNECT`.
pub async fn http_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    user: &str,
    pass: &str,
    timeout: Duration,
) -> Result<(), HandshakeError> {
    let request = http_connect_request(host, port, user, pass)
        .map_err(|_| HandshakeError::Malformed("http proxy: bad CONNECT target host"))?;
    write_exchange(stream, &request, timeout).await?;
    let headers = read_headers(stream, timeout).await?;
    let status = http_connect_status(&headers).map_err(HandshakeError::Malformed)?;
    if status != 200 {
        return Err(HandshakeError::Rejected(status));
    }
    Ok(())
}

/// SOCKS5 без авторизации (`Socks5Handshake`, `Socks5.h:177-210`).
///
/// Как и i2pd, проверяем только `REP == 0`; байт версии в ответе
/// `CONNECT` не сверяется (`Socks5ReadReply`).
///
/// # Errors
///
/// [`HandshakeError::Malformed`] — прокси отверг метод/`CONNECT`;
/// [`HandshakeError::NameTooLong`] — имя цели длиннее 255 байт.
pub async fn socks5_connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<(), HandshakeError> {
    write_exchange(stream, &socks5_greeting(), timeout).await?;
    let mut method = [0u8; 2];
    read_exact(stream, &mut method, timeout).await?;
    check_socks5_method_reply(method).map_err(HandshakeError::Malformed)?;

    let request = socks5_connect_request(host, port).map_err(|_| HandshakeError::NameTooLong)?;
    write_exchange(stream, &request, timeout).await?;
    let mut header = [0u8; 5];
    read_exact(stream, &mut header, timeout).await?;
    let tail = socks5_reply_tail_len(header).map_err(HandshakeError::Malformed)?;
    let mut rest = vec![0u8; tail];
    read_exact(stream, &mut rest, timeout).await?;
    Ok(())
}

/// `write_all` + `flush` с таймаутом обмена.
async fn write_exchange<S: AsyncWrite + Unpin>(
    stream: &mut S,
    data: &[u8],
    timeout: Duration,
) -> Result<(), HandshakeError> {
    tokio::time::timeout(timeout, stream.write_all(data))
        .await
        .map_err(|_| HandshakeError::Timeout)??;
    tokio::time::timeout(timeout, stream.flush())
        .await
        .map_err(|_| HandshakeError::Timeout)??;
    Ok(())
}

/// Дочитывает блок заголовков ответа прокси (`\r\n\r\n`).
async fn read_headers<S: AsyncRead + Unpin>(
    stream: &mut S,
    timeout: Duration,
) -> Result<Vec<u8>, HandshakeError> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let read = tokio::time::timeout(timeout, stream.read(&mut chunk))
            .await
            .map_err(|_| HandshakeError::Timeout)??;
        if read == 0 {
            return Err(HandshakeError::Malformed("http proxy: headers truncated"));
        }
        buf.extend_from_slice(&chunk[..read]);
        if let Some(end) = headers_end(&buf) {
            buf.truncate(end);
            return Ok(buf);
        }
    }
}

/// `read_exact` с таймаутом обмена.
async fn read_exact<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut [u8],
    timeout: Duration,
) -> Result<(), HandshakeError> {
    tokio::time::timeout(timeout, stream.read_exact(buf))
        .await
        .map_err(|_| HandshakeError::Timeout)??;
    Ok(())
}

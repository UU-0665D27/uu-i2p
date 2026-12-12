//! HTTP-обвязка reseed-сервера — код без сокетов.
//!
//! Вынесен из [`crate::reseed::client`], чтобы ответ можно было
//! фаззить по байтам, не поднимая TLS-сервер: скармливаем
//! [`ResponseParser`] произвольные куски «ответа сервера», а он решает,
//! собран ли ответ, нужно ли дочитать или тело закончилось по EOF.
//! Запрос сериализует [`build_get_request`] — отдельно, чтобы его можно
//! было проверить тестом без сети.
//!
//! Поддерживаются три способа задания длины тела, как у `boost::beast`
//! в `Reseeder::ReseedRequest` (`libi2pd/Reseed.cpp:780-835`):
//!
//! - `Content-Length`;
//! - `Transfer-Encoding: chunked`;
//! - «до закрытия соединения» (нет ни длины, ни chunked).
//!
//! Ответ ограничен [`MAX_RESEED_HTTP_RESPONSE`]: SU3-содержимое и так
//! не больше 128 МБ, а неограниченный буфер — это способ съесть память
//! до проверки заголовка.
//!
//! Код состояния и заголовки разбирает [`crate::http::parse_response`]
//! на `httparse`; здесь только framing тела.

use crate::http::{self, HeaderMap, StatusCode};
use crate::reseed::{RESEED_USER_AGENT, ReseedError};
use crate::su3::MAX_RESEED_CONTENT_LENGTH;
use url::Url;

/// Сериализует `GET` как `Reseeder::ReseedRequest`
/// (`Reseed.cpp:780-790`).
///
/// i2pd передаёт в request-target **полный URL** с явным портом, а не
/// path: `url.schema` уже принудительно выставлен вызывающим
/// (`HttpsRequest`/`YggdrasilRequest`), `url.port` заполнен значением по
/// умолчанию, поэтому `URL::to_string ()` печатает `schema://host:port`.
/// `Host` — без порта, IPv6-литерал в квадратных скобках
/// (`url.ipv6 ? "[" + url.host + "]" : url.host`), `user[:pass]@` — как
/// в `HTTP.cpp:252-275`.
///
/// `url::Url::host_str ()` уже возвращает IPv6-литерал в скобках —
/// ровно то, что печатает `URL::to_string` и кладётся в `Host`.
///
/// Порт берётся из исходной строки [`explicit_port`]: `url::Url`
/// нормализует `http://host:80/` до `http://host/`, а i2pd печатает
/// порт, раз он был указан.
#[must_use]
pub fn build_get_request(url: &Url, raw: &str, scheme: &str, default_port: u16) -> Vec<u8> {
    // `URL::to_string`: `user:pass@`, если есть пароль, иначе `user@`;
    // пароль без пользователя не печатается.
    let user = url.username();
    let pass = url.password().unwrap_or_default();
    let mut authority = String::new();
    if !user.is_empty() {
        authority.push_str(user);
        if !pass.is_empty() {
            authority.push(':');
            authority.push_str(pass);
        }
        authority.push('@');
    }
    let host = url.host_str().unwrap_or_default();
    authority.push_str(host);
    let port = explicit_port(raw).unwrap_or(default_port);
    let mut target = format!("{scheme}://{authority}:{port}{}", url.path());
    if let Some(query) = url.query() {
        target.push('?');
        target.push_str(query);
    }
    if let Some(fragment) = url.fragment() {
        target.push('#');
        target.push_str(fragment);
    }
    format!("GET {target} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {RESEED_USER_AGENT}\r\n\r\n")
        .into_bytes()
}

/// Порт, явно указанный в строке URL, — до нормализации `url::Url`.
///
/// `Url::port ()` возвращает `None` и когда порта нет, и когда он равен
/// дефолтному для разобранной схемы (`http://host:80/`). `URL::parse`
/// в i2pd порт не трогает (`HTTP.cpp:136-170`), а `URL::to_string`
/// печатает его, если он ненулевой (`HTTP.cpp:252-265`), поэтому
/// `HttpsRequest` для `http://host:80/` шлёт `https://host:80/…`.
///
/// Строка уже проверена `url::Url`, так что здесь только поиск
/// `[userinfo@]host:port` в authority.
#[must_use]
pub fn explicit_port(raw: &str) -> Option<u16> {
    let authority = raw.split_once("://")?.1;
    let authority = authority.split(['/', '?', '#']).next().unwrap_or(authority);
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let port = if let Some(rest) = authority.strip_prefix('[') {
        rest.split_once(']')?.1.strip_prefix(':')?
    } else {
        authority.rsplit_once(':')?.1
    };
    port.parse().ok()
}

/// Хост для DNS/TLS и прокси-туннеля — без квадратных скобок.
///
/// `url::Url::host_str ()` возвращает IPv6-литерал в скобках
/// (`[200::1]`), а `getaddrinfo`, `ServerName` и `CONNECT`/SOCKS5 ждут
/// адрес без них; i2pd хранит `URL::host` уже без скобок
/// (`HTTP.cpp:152-157`).
#[must_use]
pub fn bare_host(url: &Url) -> Option<String> {
    Some(match url.host()? {
        url::Host::Ipv6(address) => address.to_string(),
        url::Host::Ipv4(address) => address.to_string(),
        url::Host::Domain(domain) => domain.to_owned(),
    })
}

/// Верхняя граница буфера ответа: максимальное содержимое SU3 плюс
/// запас на заголовок и подпись.
pub const MAX_RESEED_HTTP_RESPONSE: usize = MAX_RESEED_CONTENT_LENGTH + 1024 * 1024;

/// Готовый HTTP-ответ.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Код состояния.
    pub status: StatusCode,
    /// Заголовки.
    pub headers: HeaderMap,
    /// Тело после декодирования chunked/`Content-Length`.
    pub body: Vec<u8>,
}

/// Как задана длина тела.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    /// `Content-Length`.
    Fixed(usize),
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// Ни длины, ни chunked — до EOF.
    UntilEof,
}

/// Инкрементальный разбор ответа: `feed` можно звать сколько угодно раз,
/// как `async_read` у beast дочитывает сокет.
#[derive(Debug, Default)]
pub struct ResponseParser {
    buf: Vec<u8>,
}

impl ResponseParser {
    /// Пустой парсер.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Сколько байт уже накоплено.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.buf.len()
    }

    /// Буфер пуст.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Добавляет прочитанные из сокета байты.
    ///
    /// `Ok(Some(response))` — ответ собран целиком; `Ok(None)` — нужно
    /// ещё данных.
    ///
    /// # Errors
    ///
    /// - [`ReseedError::MalformedResponse`] — синтаксис заголовков или
    ///   chunked;
    /// - [`ReseedError::MalformedResponse`] — ответ больше
    ///   [`MAX_RESEED_HTTP_RESPONSE`].
    pub fn feed(&mut self, bytes: &[u8]) -> Result<Option<HttpResponse>, ReseedError> {
        if self.buf.len() + bytes.len() > MAX_RESEED_HTTP_RESPONSE {
            return Err(ReseedError::MalformedResponse("http response too large"));
        }
        self.buf.extend_from_slice(bytes);
        self.try_finish()
    }

    /// Закрывает соединение: тело без framing'а заканчивается здесь.
    ///
    /// # Errors
    ///
    /// [`ReseedError::MalformedResponse`], если заголовки или тело так и
    /// не собраны.
    pub fn finish(&mut self) -> Result<HttpResponse, ReseedError> {
        if let Some(head) = self.parse_head()?
            && matches!(head.kind, BodyKind::UntilEof)
        {
            return Ok(HttpResponse {
                status: head.status,
                headers: head.headers,
                body: self.buf[head.header_len..].to_vec(),
            });
        }
        if let Some(response) = self.try_finish()? {
            return Ok(response);
        }
        Err(ReseedError::MalformedResponse("incomplete response"))
    }

    fn try_finish(&self) -> Result<Option<HttpResponse>, ReseedError> {
        let Some(head) = self.parse_head()? else {
            return Ok(None);
        };
        let body = &self.buf[head.header_len..];
        let body = match head.kind {
            BodyKind::Fixed(length) => {
                if body.len() < length {
                    return Ok(None);
                }
                body[..length].to_vec()
            }
            BodyKind::Chunked => {
                let Some((decoded, _)) = decode_chunked(body)? else {
                    return Ok(None);
                };
                decoded
            }
            // Нужен EOF, `feed` его не имитирует.
            BodyKind::UntilEof => return Ok(None),
        };
        Ok(Some(HttpResponse {
            status: head.status,
            headers: head.headers,
            body,
        }))
    }

    fn parse_head(&self) -> Result<Option<Head>, ReseedError> {
        let Some((response, header_len)) = http::parse_response(&self.buf)
            .map_err(|_| ReseedError::MalformedResponse("bad headers"))?
        else {
            return Ok(None);
        };
        let status = response.status();
        let headers = response.headers().clone();
        let kind = if http::is_chunked(&headers) {
            BodyKind::Chunked
        } else if let Some(length) = headers
            .get(http::HeaderName::from_static("content-length"))
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok())
        {
            BodyKind::Fixed(length)
        } else {
            BodyKind::UntilEof
        };
        Ok(Some(Head {
            header_len,
            status,
            headers,
            kind,
        }))
    }
}

/// Разобранный заголовок ответа.
struct Head {
    header_len: usize,
    status: StatusCode,
    headers: HeaderMap,
    kind: BodyKind,
}

/// Разбирает тело `Transfer-Encoding: chunked`.
///
/// `Ok(Some((body, consumed)))` — поток завершён терминальным chunk'ом
/// (`consumed` — сколько байт тела занято). `Ok(None)` — данных ещё не
/// хватает.
///
/// # Errors
///
/// [`ReseedError::MalformedResponse`], если размер chunk'а не
/// hex-число или нет `CRLF` после данных.
pub fn decode_chunked(body: &[u8]) -> Result<Option<(Vec<u8>, usize)>, ReseedError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(line_end) = find_crlf(body, pos) else {
            return Ok(None);
        };
        let line = &body[pos..line_end];
        let size_text = line
            .split(|&b| b == b';')
            .next()
            .unwrap_or_default()
            .trim_ascii();
        let size_text = std::str::from_utf8(size_text)
            .map_err(|_| ReseedError::MalformedResponse("chunk size is not ASCII"))?;
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| ReseedError::MalformedResponse("bad chunk size"))?;
        pos = line_end + 2;
        if size == 0 {
            // Завершающий chunk: ищем пустую строку после trailers.
            let end = find_crlf(body, pos).map(|offset| offset + 2);
            let Some(end) = end else { return Ok(None) };
            return Ok(Some((out, end)));
        }
        let chunk_end = pos
            .checked_add(size)
            .ok_or(ReseedError::MalformedResponse("chunk size overflow"))?;
        if chunk_end + 2 > body.len() {
            return Ok(None);
        }
        out.extend_from_slice(&body[pos..chunk_end]);
        if &body[chunk_end..chunk_end + 2] != b"\r\n" {
            return Err(ReseedError::MalformedResponse("bad chunk terminator"));
        }
        pos = chunk_end + 2;
    }
}

fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    buf.get(from..)?
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|offset| from + offset)
}

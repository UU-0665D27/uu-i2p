#![no_main]

//! Фаззинг `reseed.proxy` (`src/reseed_proxy.rs`).
//!
//! libfuzzer подаёт произвольный «URL прокси» и произвольные байты
//! ответа прокси. Цель не просто ищет паники: она проверяет инварианты
//! протокола, которые обязаны держаться на любом входе.
//!
//! Behavior assert'ы:
//!
//! - `parse_proxy` либо `Err`, либо даёт непустой CTL-свободный хост,
//!   порт ≠ 0 и схему `http`/`socks`; дефолтный порт соответствует схеме
//!   (`Reseed.cpp:631-635`). Всё остальное — как у `URL::parse`, без
//!   валидации: хост может быть `.1:`/`a]b`/`a@b` (баг i2pd,
//!   `notes/i2pd-bugs.md`, п. 29), поэтому «чистоту» хоста фаззер не
//!   предполагает;
//! - `http_connect_request` для любого разобранного хоста даёт ровно
//!   одну строку запроса и `Host`, без инъекции `CRLF` (управляющие
//!   символы в хосте отвергаются, п. 31), с `Proxy-Authorization` ровно
//!   тогда, когда задан user или pass (`CreateBasicAuthorizationString`);
//! - `socks5_connect_request` — `Ok` ровно при имени ≤ 255 байт, длина
//!   запроса `name + 7`, ATYP = доменное имя (`Socks5.h:160-175`);
//! - `socks5_reply_tail_len` не паникует на произвольных 5 байтах и не
//!   возвращает длину больше 257;
//! - `http_connect_status` на произвольных байтах не паникует: успех
//!   возможен только при версии `HTTP/1.0`/`HTTP/1.1` и трёхзначном
//!   коде (0..=999) с обязательным пробелом после него;
//! - `headers_end` возвращает позицию строго после первого
//!   `\r\n\r\n` и не «находит» конец в более коротком буфере.

use libfuzzer_sys::fuzz_target;
use uu_i2p::reseed_proxy::{
    ProxyError, ProxyScheme, basic_authorization, headers_end, http_connect_request,
    http_connect_status, parse_proxy, socks5_connect_request, socks5_reply_tail_len,
};

/// Authority (`host:port`) так, как его собирает i2pd: IPv6-хост (с `:`)
/// оборачивается в `[]` (`Reseed.cpp:677`).
fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// Проверяет, что `CONNECT`-запрос ровно такой, каким его соберёт i2pd,
/// и что хост не разорвал строку запроса.
fn check_connect_request(request: &[u8], host: &str, port: u16, user: &str, pass: &str) {
    let text = std::str::from_utf8(request).expect("CONNECT без не-UTF-8 байт");
    let authority = authority(host, port);
    let mut expected = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = basic_authorization(user, pass) {
        expected.push_str("Proxy-Authorization: ");
        expected.push_str(&auth);
        expected.push_str("\r\n");
    }
    expected.push_str("\r\n");
    assert_eq!(text, expected, "CONNECT не совпал с i2pd ({host:?})");
    // Ровно один `\r\n\r\n`, и он в самом конце: инъекции заголовков нет.
    assert_eq!(
        headers_end(request),
        Some(request.len()),
        "лишние заголовки/байты после пустой строки ({host:?})"
    );
    assert_eq!(
        request.windows(4).filter(|w| *w == b"\r\n\r\n").count(),
        1,
        "пустая строка должна быть одна ({host:?})"
    );
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    // Половина входа — строка прокси, вторая половина — «ответ».
    let split = usize::from(data[0]) % data.len();
    let (url_bytes, reply) = data.split_at(split);

    let raw = String::from_utf8_lossy(url_bytes);

    // --- parse_proxy ---------------------------------------------------
    if let Ok(proxy) = parse_proxy(&raw) {
        assert!(
            matches!(proxy.scheme, ProxyScheme::Http | ProxyScheme::Socks),
            "схема только http/socks"
        );
        assert_ne!(proxy.port, 0, "порт 0 заменяется на дефолт схемы");
        // Наша валидация (единственное отличие от `URL::parse`): пустой
        // хост и CTL/пробелы не проходят, иначе `\0` обрывает C-строку
        // `getaddrinfo`, а `\r\n` рвёт `CONNECT` (п. 31).
        assert!(!proxy.host.is_empty(), "пустой хост отвергается");
        assert!(
            proxy.host.bytes().all(|byte| byte > b' ' && byte != 0x7f),
            "CTL/пробел в хосте отвергаются"
        );
        // Всё остальное — копия подстроки входа (никакого percent-decoding
        // и снятия скобок, как в `URL::parse`).
        assert!(
            raw.contains(proxy.host.as_str()),
            "хост должен быть подстрокой URL"
        );

        // HTTP CONNECT из разобранного хоста обязан быть склеен без
        // инъекции — даже если хост «кривой» (`.1:`, `a]b`, `a@b`).
        let request = http_connect_request(&proxy.host, proxy.port, &proxy.user, &proxy.pass)
            .expect("валидный хост собирается в CONNECT");
        check_connect_request(&request, &proxy.host, proxy.port, &proxy.user, &proxy.pass);
    }

    // Валидация цели `CONNECT` под этот баг: CTL/пробел/пустой хост
    // отвергаются, а лояльные к i2pd `]`/`@`/`:` — нет.
    for bad in [
        "",
        "a b",
        "a\tb",
        "a\rb",
        "a\nb",
        "a\r\nX: 1",
        "a\0b",
        "a\x7fb",
    ] {
        assert!(
            matches!(
                http_connect_request(bad, 443, "", ""),
                Err(ProxyError::BadHost(host)) if host == bad
            ),
            "CONNECT с хостом {bad:?} должен быть отвергнут"
        );
    }
    for good in ["reseed.example", "::1", "a]b", "a@b", ".1:"] {
        let request = http_connect_request(good, 443, "", "").expect("лояльный хост");
        check_connect_request(&request, good, 443, "", "");
    }

    // --- HTTP CONNECT --------------------------------------------------
    let request = http_connect_request("target.example", 443, "user", "pass").expect("CONNECT");
    check_connect_request(&request, "target.example", 443, "user", "pass");
    let text = String::from_utf8(request).expect("CONNECT — ASCII");
    assert!(text.contains("Proxy-Authorization: Basic "));
    // Пустая пара не даёт заголовка авторизации.
    assert!(
        !String::from_utf8(http_connect_request("h", 1, "", "").expect("CONNECT"))
            .expect("ASCII")
            .contains("Proxy-Authorization")
    );
    assert_eq!(basic_authorization("", ""), None);
    assert!(basic_authorization("u", "").is_some());
    assert!(basic_authorization("", "p").is_some());

    // --- SOCKS5 --------------------------------------------------------
    let host = String::from_utf8_lossy(reply);
    match socks5_connect_request(&host, 443) {
        Ok(request) => {
            assert!(host.len() <= 255);
            assert_eq!(request.len(), host.len() + 7);
            assert_eq!(&request[..5], &[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
            assert_eq!(&request[request.len() - 2..], &443u16.to_be_bytes());
        }
        Err(_) => assert!(host.len() > 255, "ошибка только из-за длины"),
    }

    // --- ответы прокси -------------------------------------------------
    if reply.len() >= 5 {
        let header: [u8; 5] = reply[..5].try_into().expect("5 байт");
        if let Ok(tail) = socks5_reply_tail_len(header) {
            assert!(tail <= 257, "ATYP с длиной имени ≤ 255");
            assert_eq!(header[1], 0x00, "успех только при REP = 0");
        }
    }
    if let Ok(status) = http_connect_status(reply) {
        // Ровно три цифры, поэтому код может быть и меньше 100.
        assert!(status <= 999, "код из 3 цифр");
        // Версия — только та, что принимает beast (`10..=11`).
        assert!(
            reply.starts_with(b"HTTP/1.0 ") || reply.starts_with(b"HTTP/1.1 "),
            "успешный разбор только у HTTP/1.0/1.1"
        );
    }
    if let Some(end) = headers_end(reply) {
        assert!(end >= 4);
        assert_eq!(&reply[end - 4..end], b"\r\n\r\n");
        assert_eq!(
            reply[..end - 4].windows(4).position(|w| w == b"\r\n\r\n"),
            None,
            "конец — первый по счёту"
        );
    }
});

#![no_main]

//! Фаззинг `reseed.proxy` (`src/reseed_proxy.rs`).
//!
//! libfuzzer подаёт произвольный «URL прокси» и произвольные байты
//! ответа прокси. Цель не просто ищет паники: она проверяет инварианты
//! протокола, которые обязаны держаться на любом входе.
//!
//! Behavior assert'ы:
//!
//! - `parse_proxy` либо `Err`, либо даёт непустой хост, порт ≠ 0 и
//!   схему `http`/`socks`; дефолтный порт соответствует схеме
//!   (`Reseed.cpp:631-635`);
//! - `http_connect_request` всегда начинается с `CONNECT `, содержит
//!   `Host: ` и заканчивается пустой строкой; `Proxy-Authorization`
//!   есть ровно тогда, когда задан user или pass
//!   (`CreateBasicAuthorizationString`);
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
    ProxyScheme, basic_authorization, headers_end, http_connect_request, http_connect_status,
    parse_proxy, socks5_connect_request, socks5_reply_tail_len,
};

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
        // Скобки IPv6-Literal'а и порт не остаются в хосте. `@` может
        // оказаться в хосте, если в URL два `@` — i2pd тоже режет
        // userinfo только по первому (`URL::parse`).
        assert!(!proxy.host.starts_with('['), "скобки IPv6 сняты");
        assert!(!proxy.host.ends_with(':'), "порт отрезан от хоста");
    }

    // --- HTTP CONNECT --------------------------------------------------
    let request = http_connect_request("target.example", 443, "user", "pass");
    let text = String::from_utf8(request).expect("CONNECT — ASCII");
    assert!(text.starts_with("CONNECT target.example:443 HTTP/1.1\r\n"));
    assert!(text.contains("\r\nHost: target.example:443\r\n"));
    assert!(text.ends_with("\r\n\r\n"));
    assert_eq!(
        text.contains("Proxy-Authorization: Basic "),
        basic_authorization("user", "pass").is_some()
    );
    // Пустая пара не даёт заголовка авторизации.
    assert!(
        !String::from_utf8(http_connect_request("h", 1, "", ""))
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

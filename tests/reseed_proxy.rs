//! Тесты разбора `reseed.proxy` и рукопожатий с прокси
//! ([`uu_i2p::reseed_proxy`]).
//!
//! Рукопожатия проверяются на `tokio::io::duplex`: поддельный прокси
//! читает запрос по байтам и отвечает ровно тем, что требует
//! `Socks5.сpp`/`Reseed.cpp`, — сети нет.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use uu_i2p::reseed_proxy::{
    HandshakeError, ProxyError, ProxyScheme, basic_authorization, check_socks5_method_reply,
    headers_end, http_connect, http_connect_request, http_connect_status, parse_proxy,
    socks5_connect, socks5_connect_request, socks5_greeting, socks5_reply_tail_len,
};

const TIMEOUT: Duration = Duration::from_secs(5);

// --- разбор URL ------------------------------------------------------------

#[test]
fn http_proxy_defaults_to_port_80() {
    let proxy = parse_proxy("http://proxy.example/ignored?q=1").expect("proxy");
    assert_eq!(proxy.scheme, ProxyScheme::Http);
    assert_eq!(proxy.host, "proxy.example");
    assert_eq!(proxy.port, 80);
    assert_eq!(proxy.user, "");
    assert_eq!(proxy.pass, "");
}

#[test]
fn socks_proxy_defaults_to_port_1080() {
    let proxy = parse_proxy("socks://proxy.example").expect("proxy");
    assert_eq!(proxy.scheme, ProxyScheme::Socks);
    assert_eq!(proxy.port, 1080);
}

#[test]
fn proxy_keeps_explicit_port_and_credentials() {
    let proxy = parse_proxy("socks://user:pa:ss@10.0.0.1:9050").expect("proxy");
    assert_eq!(proxy.host, "10.0.0.1");
    assert_eq!(proxy.port, 9050);
    // Первое `:` отделяет пароль, остальное — часть пароля.
    assert_eq!(proxy.user, "user");
    assert_eq!(proxy.pass, "pa:ss");
}

#[test]
fn proxy_userinfo_requires_at_before_path() {
    // `@` после `/` — не userinfo (`URL::parse` ищет `@` до первого `/`).
    let proxy = parse_proxy("http://proxy.example/path@x:1").expect("proxy");
    assert_eq!(proxy.host, "proxy.example");
    assert_eq!(proxy.port, 80);
    assert_eq!(proxy.user, "");
}

#[test]
fn proxy_supports_ipv6_literal() {
    let proxy = parse_proxy("http://[::1]:8080").expect("proxy");
    assert_eq!(proxy.host, "::1");
    assert_eq!(proxy.port, 8080);

    let proxy = parse_proxy("socks://[::1]").expect("proxy");
    assert_eq!(proxy.host, "::1");
    assert_eq!(proxy.port, 1080);
}

#[test]
fn proxy_matches_i2pd_url_parse_laxness() {
    // `i2p::http::URL::parse` не проверяет символы хоста: `]`, `[` и
    // второй `@` остаются в `host`. Проверено прогоном самой функции из
    // `libi2pd.a` (2026-12-10): `http://a]b:1` → host `a]b`,
    // `http://a[b:1` → host `a[b`, `http://a@b@c:1` → user `a`,
    // host `b@c`. Повторяем один в один — это не наша валидация.
    let proxy = parse_proxy("http://a]b:1").expect("proxy");
    assert_eq!(proxy.host, "a]b");
    assert_eq!(proxy.port, 1);

    let proxy = parse_proxy("http://a[b:1").expect("proxy");
    assert_eq!(proxy.host, "a[b");

    let proxy = parse_proxy("http://a@b@c:1").expect("proxy");
    assert_eq!(proxy.user, "a");
    assert_eq!(proxy.host, "b@c");

    // Явный порт `0` — дефолт схемы (`!proxyUrl.port` в
    // `Reseed.cpp:631-635`), как и отсутствие порта.
    assert_eq!(parse_proxy("http://host:0").expect("proxy").port, 80);
    assert_eq!(parse_proxy("socks://host:0").expect("proxy").port, 1080);
}

#[test]
fn proxy_rejects_bad_scheme_and_port() {
    assert_eq!(parse_proxy(""), Err(ProxyError::Empty));
    assert!(matches!(
        parse_proxy("127.0.0.1:9050"),
        Err(ProxyError::UnsupportedScheme(_))
    ));
    // i2pd понимает только `http` и `socks` (`Reseed.cpp:637`).
    assert!(matches!(
        parse_proxy("socks5://127.0.0.1:9050"),
        Err(ProxyError::UnsupportedScheme(scheme)) if scheme == "socks5"
    ));
    assert!(matches!(
        parse_proxy("https://proxy.example"),
        Err(ProxyError::UnsupportedScheme(scheme)) if scheme == "https"
    ));
    assert!(matches!(
        parse_proxy("http://proxy.example:abc"),
        Err(ProxyError::BadPort(port)) if port == "abc"
    ));
    assert!(matches!(
        parse_proxy("http://proxy.example:70000"),
        Err(ProxyError::BadPort(_))
    ));
    // Пустой порт — ошибка `from_chars`, а не «порт по умолчанию».
    assert!(matches!(
        parse_proxy("http://proxy.example:"),
        Err(ProxyError::BadPort(_))
    ));
    assert!(matches!(
        parse_proxy("http://[::1"),
        Err(ProxyError::BadIpv6)
    ));
    assert!(parse_proxy("http://").is_err());
}

// --- запросы ---------------------------------------------------------------

#[test]
fn http_connect_request_matches_i2pd() {
    assert_eq!(
        http_connect_request("reseed.example", 443, "", "").expect("request"),
        b"CONNECT reseed.example:443 HTTP/1.1\r\nHost: reseed.example:443\r\n\r\n"
    );
    // IPv6 оборачивается в скобки (`Reseed.cpp:677`).
    assert_eq!(
        http_connect_request("::1", 443, "", "").expect("request"),
        b"CONNECT [::1]:443 HTTP/1.1\r\nHost: [::1]:443\r\n\r\n"
    );
    // Basic-авторизация — стандартный base64 (`CreateBasicAuthorizationString`).
    assert_eq!(
        http_connect_request("h", 1, "user", "pass").expect("request"),
        b"CONNECT h:1 HTTP/1.1\r\nHost: h:1\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
    );
}

#[test]
fn http_connect_rejects_host_that_breaks_the_request_line() {
    // i2pd не проверяет хост и подставляет его в строку `CONNECT`
    // (`Reseed.cpp:677`): `\r\n` даёт инъекцию заголовков. Мы такие
    // хосты отвергаем (notes/i2pd-bugs.md, п. 31).
    for bad in [
        "",
        "a b",
        "a\tb",
        "a\rb",
        "a\nb",
        "a\r\nX-Injected: 1",
        "a\0b",
        "a\x7fb",
    ] {
        assert!(
            matches!(
                http_connect_request(bad, 443, "", ""),
                Err(ProxyError::BadHost(host)) if host == bad
            ),
            "{bad:?} должен быть отвергнут"
        );
    }
    // Лояльность `URL::parse` к `[`/`]`/`@` остаётся: это не CTL,
    // строку запроса они не разрывают. `[.1:]` — как в i2pd: хост
    // получается `.1:` (висящее `:`) и отвергать его не за что.
    let lax = parse_proxy("http://[.1:]....").expect("proxy как в i2pd");
    assert_eq!(lax.host, ".1:");
    assert!(http_connect_request(&lax.host, lax.port, "", "").is_ok());
    assert!(http_connect_request("a]b", 1, "", "").is_ok());
    assert!(http_connect_request("a@b", 1, "", "").is_ok());
}

#[test]
fn proxy_rejects_host_that_breaks_dns_or_connect() {
    // `\0` в i2pd обрывает C-строку `getaddrinfo`, `\r\n` — строку
    // `CONNECT`; пустой хост заведомо нерабочий (notes/i2pd-bugs.md,
    // п. 31).
    for bad in [
        "http://:80",
        "http:// host:80",
        "http://ho st:80",
        "http://ho\tst:80",
        "http://ho\rst:80",
        "http://ho\nst:80",
        "http://ho\0st:80",
        "http://ho\x7fst:80",
    ] {
        assert!(
            matches!(parse_proxy(bad), Err(ProxyError::BadHost(_))),
            "{bad:?} должен быть отвергнут"
        );
    }
}

#[test]
fn basic_authorization_skips_empty_credentials() {
    assert_eq!(basic_authorization("", ""), None);
    assert_eq!(
        basic_authorization("user", ""),
        Some("Basic dXNlcjo=".to_owned())
    );
    assert_eq!(basic_authorization("", "pw"), Some("Basic OnB3".to_owned()));
}

#[test]
fn socks5_connect_request_is_domain_name_atyp() {
    assert_eq!(socks5_greeting(), [0x05, 0x01, 0x00]);
    let request = socks5_connect_request("reseed.example", 443).expect("request");
    assert_eq!(&request[..5], &[0x05, 0x01, 0x00, 0x03, 14]);
    assert_eq!(&request[5..19], b"reseed.example");
    assert_eq!(&request[19..], &443u16.to_be_bytes());

    let long = "a".repeat(256);
    assert_eq!(
        socks5_connect_request(&long, 1),
        Err(ProxyError::NameTooLong)
    );
    // Ровно 255 — ещё можно (`addr.length () <= 255`).
    assert!(socks5_connect_request(&"a".repeat(255), 1).is_ok());
}

// --- ответы ----------------------------------------------------------------

#[test]
fn socks5_method_reply_requires_no_auth() {
    assert!(check_socks5_method_reply([0x05, 0x00]).is_ok());
    assert!(check_socks5_method_reply([0x05, 0x02]).is_err());
    assert!(check_socks5_method_reply([0x04, 0x00]).is_err());
}

#[test]
fn socks5_reply_tail_len_follows_address_type() {
    assert_eq!(socks5_reply_tail_len([0x05, 0x00, 0x00, 0x01, 1]), Ok(6));
    assert_eq!(socks5_reply_tail_len([0x05, 0x00, 0x00, 0x04, 1]), Ok(18));
    assert_eq!(socks5_reply_tail_len([0x05, 0x00, 0x00, 0x03, 7]), Ok(9));
    assert!(socks5_reply_tail_len([0x04, 0x00, 0x00, 0x01, 1]).is_err());
    assert!(socks5_reply_tail_len([0x05, 0x05, 0x00, 0x01, 1]).is_err());
    assert!(socks5_reply_tail_len([0x05, 0x00, 0x00, 0x02, 1]).is_err());
}

#[test]
fn http_connect_status_follows_beast_grammar() {
    // `status-line = HTTP-version SP status-code SP reason-phrase CRLF`
    // (`boost/beast/http/detail/basic_parser.ipp`), версия только 1.0/1.1.
    assert_eq!(
        http_connect_status(b"HTTP/1.1 200 Connection established\r\n\r\n"),
        Ok(200)
    );
    assert_eq!(http_connect_status(b"HTTP/1.0 407 auth\r\n\r\n"), Ok(407));
    // Три цифры без ограничения снизу: `000` — это `status::unknown`,
    // его отвергает уже `http_connect` (сравнение с 200).
    assert_eq!(http_connect_status(b"HTTP/1.1 000 X\r\n"), Ok(0));
    assert_eq!(http_connect_status(b"HTTP/1.1 099 X\r\n"), Ok(99));
    assert_eq!(http_connect_status(b"HTTP/1.1 999 X\r\n"), Ok(999));
    // Пустой reason-phrase допустим, но пробел после кода обязателен.
    assert_eq!(http_connect_status(b"HTTP/1.1 200 "), Ok(200));
    // HTAB в reason-phrase разрешён, управляющие символы и DEL — нет.
    assert_eq!(http_connect_status(b"HTTP/1.1 200 O\tK\r\n"), Ok(200));
    assert!(http_connect_status(b"HTTP/1.1 200 O\x01K\r\n").is_err());
    assert!(http_connect_status(b"HTTP/1.1 200 O\x7fK\r\n").is_err());

    assert!(http_connect_status(b"ICY 200 OK\r\n").is_err());
    assert!(http_connect_status(b"HTTP/2.0 200 OK\r\n").is_err());
    assert!(http_connect_status(b"HTTP/1.2 200 OK\r\n").is_err());
    assert!(http_connect_status(b"HTTP/1.10 200 OK\r\n").is_err());
    assert!(http_connect_status(b"HTTP/1.1  200 OK\r\n").is_err());
    assert!(http_connect_status(b"HTTP/1.1 200\r\n").is_err());
    assert!(http_connect_status(b"HTTP/1.1 20 OK\r\n").is_err());
    assert!(http_connect_status(b"HTTP/1.1 2000 OK\r\n").is_err());
    assert!(http_connect_status(b"HTTP/1.1 abc\r\n").is_err());
    assert!(http_connect_status(b"HTTP/1.1\r\n").is_err());
}

#[test]
fn headers_end_requires_blank_line() {
    assert_eq!(headers_end(b"HTTP/1.1 200 OK\r\n"), None);
    assert_eq!(headers_end(b"HTTP/1.1 200 OK\r\n\r\nrest"), Some(19));
    // LF без CR не считается концом блока.
    assert_eq!(headers_end(b"HTTP/1.1 200 OK\n\n"), None);
}

// --- рукопожатия на duplex -------------------------------------------------

/// Читает из поддельного прокси до `\r\n\r\n` включительно.
async fn read_request(server: &mut DuplexStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        server.read_exact(&mut byte).await.expect("запрос");
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            return buf;
        }
    }
}

#[tokio::test]
async fn http_connect_succeeds_through_duplex() {
    let (mut client, mut server) = duplex(1024);
    let proxy = tokio::spawn(async move {
        let request = read_request(&mut server).await;
        assert_eq!(
            request,
            b"CONNECT reseed.example:443 HTTP/1.1\r\nHost: reseed.example:443\r\n\r\n"
        );
        server
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .expect("ответ");
        server
    });

    http_connect(&mut client, "reseed.example", 443, "", "", TIMEOUT)
        .await
        .expect("CONNECT");
    // После CONNECT туннель остаётся открытым — TLS пойдёт по нему.
    let _stream = proxy.await.expect("задача");
}

#[tokio::test]
async fn http_connect_rejects_non_200() {
    let (mut client, mut server) = duplex(1024);
    tokio::spawn(async move {
        let _ = read_request(&mut server).await;
        server
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .expect("ответ");
    });

    let error = http_connect(&mut client, "h", 1, "", "", TIMEOUT)
        .await
        .expect_err("отказ прокси");
    assert!(matches!(error, HandshakeError::Rejected(407)), "{error}");
}

#[tokio::test]
async fn http_connect_rejects_status_below_100() {
    let (mut client, mut server) = duplex(1024);
    tokio::spawn(async move {
        let _ = read_request(&mut server).await;
        server
            .write_all(b"HTTP/1.1 000 Unknown\r\n\r\n")
            .await
            .expect("ответ");
    });

    // beast разбирает `000` как `status::unknown`, i2pd сравнивает с
    // `status::ok` (`Reseed.cpp:697`) и отвергает.
    let error = http_connect(&mut client, "h", 1, "", "", TIMEOUT)
        .await
        .expect_err("не 200");
    assert!(matches!(error, HandshakeError::Rejected(0)), "{error}");
}

#[tokio::test]
async fn http_connect_rejects_truncated_headers() {
    let (mut client, mut server) = duplex(64);
    tokio::spawn(async move {
        let _ = read_request(&mut server).await;
        server
            .write_all(b"HTTP/1.1 200 OK\r\n")
            .await
            .expect("ответ");
        // Закрываем без пустой строки.
    });

    let error = http_connect(&mut client, "h", 1, "", "", TIMEOUT)
        .await
        .expect_err("обрезанный ответ");
    assert!(matches!(error, HandshakeError::Malformed(_)), "{error}");
}

#[tokio::test]
async fn socks5_connect_succeeds_through_duplex() {
    let (mut client, mut server) = duplex(1024);
    let proxy = tokio::spawn(async move {
        let mut greeting = [0u8; 3];
        server.read_exact(&mut greeting).await.expect("greeting");
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        server.write_all(&[0x05, 0x00]).await.expect("метод");

        let mut request = [0u8; 5];
        server.read_exact(&mut request).await.expect("запрос");
        assert_eq!(request, [0x05, 0x01, 0x00, 0x03, 3]);
        let mut name_and_port = [0u8; 5];
        server
            .read_exact(&mut name_and_port)
            .await
            .expect("имя и порт");
        assert_eq!(&name_and_port[..3], b"h:1");
        assert_eq!(&name_and_port[3..], &1u16.to_be_bytes());
        server
            .write_all(&[0x05, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00])
            .await
            .expect("ответ");
        server
    });

    socks5_connect(&mut client, "h:1", 1, TIMEOUT)
        .await
        .expect("SOCKS5");
    proxy.await.expect("задача");
}

#[tokio::test]
async fn socks5_connect_rejects_auth_required() {
    let (mut client, mut server) = duplex(64);
    tokio::spawn(async move {
        let mut greeting = [0u8; 3];
        server.read_exact(&mut greeting).await.expect("greeting");
        server.write_all(&[0x05, 0x02]).await.expect("метод");
    });

    let error = socks5_connect(&mut client, "h", 1, TIMEOUT)
        .await
        .expect_err("нужна авторизация");
    assert!(matches!(error, HandshakeError::Malformed(_)), "{error}");
}

#[tokio::test]
async fn socks5_connect_rejects_failed_connect() {
    let (mut client, mut server) = duplex(64);
    tokio::spawn(async move {
        let mut greeting = [0u8; 3];
        server.read_exact(&mut greeting).await.expect("greeting");
        server.write_all(&[0x05, 0x00]).await.expect("метод");
        let mut request = vec![0u8; 5 + 1 + 2];
        server.read_exact(&mut request).await.expect("запрос");
        // REP = 5 (connection refused).
        server
            .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .expect("ответ");
    });

    let error = socks5_connect(&mut client, "h", 1, TIMEOUT)
        .await
        .expect_err("CONNECT отвергнут");
    assert!(matches!(error, HandshakeError::Malformed(_)), "{error}");
}

#[tokio::test]
async fn socks5_connect_rejects_long_name() {
    let (mut client, mut server) = duplex(1024);
    tokio::spawn(async move {
        let mut greeting = [0u8; 3];
        server.read_exact(&mut greeting).await.expect("greeting");
        server.write_all(&[0x05, 0x00]).await.expect("метод");
    });

    let long = "a".repeat(256);
    let error = socks5_connect(&mut client, &long, 1, TIMEOUT)
        .await
        .expect_err("имя длиннее 255");
    assert!(matches!(error, HandshakeError::NameTooLong), "{error}");
}

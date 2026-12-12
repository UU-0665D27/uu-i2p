//! Тесты HTTP-обвязки reseed-сервера (`src/reseed_http.rs`).
//!
//! Парсер инкрементальный: ответ подаётся кусками, как его читает сокет
//! в `src/reseed/client.rs`. Здесь проверяются три способа framing'а тела
//! (как у `boost::beast` в `Reseeder::ReseedRequest`, `Reseed.cpp:780`).

use uu_i2p::reseed_http::{
    ResponseParser, bare_host, build_get_request, decode_chunked, explicit_port,
};

#[test]
fn parses_content_length_across_chunks() {
    let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloEXTRA";
    let mut parser = ResponseParser::new();
    let mut parsed = None;
    for chunk in response.chunks(3) {
        if let Some(response) = parser.feed(chunk).expect("feed") {
            parsed = Some(response);
            break;
        }
    }
    let parsed = parsed.expect("ответ собран");
    assert_eq!(parsed.status.as_u16(), 200);
    assert_eq!(parsed.body, b"hello");
}

#[test]
fn waits_for_full_content_length() {
    let mut parser = ResponseParser::new();
    let first = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab";
    assert!(parser.feed(first).expect("feed").is_none());
    let second = b"cd";
    let parsed = parser.feed(second).expect("feed").expect("ответ собран");
    assert_eq!(parsed.body, b"abcd");
}

#[test]
fn parses_chunked_body() {
    let response =
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;ext=1\r\n world\r\n0\r\n\r\n";
    let mut parser = ResponseParser::new();
    let parsed = parser.feed(response).expect("feed").expect("ответ собран");
    assert_eq!(parsed.body, b"hello world");
}

#[test]
fn chunked_body_waits_for_terminator() {
    let partial = b"5\r\nhello\r\n";
    assert!(decode_chunked(partial).expect("разбор").is_none());
}

#[test]
fn rejects_bad_chunk_size() {
    let mut parser = ResponseParser::new();
    let headers = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert!(parser.feed(headers).expect("заголовки").is_none());
    assert!(parser.feed(b"zz\r\n").is_err());
}

#[test]
fn body_without_framing_ends_on_eof() {
    let response = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nuntil-eof";
    let mut parser = ResponseParser::new();
    assert!(parser.feed(response).expect("feed").is_none());
    let parsed = parser.finish().expect("EOF завершает тело");
    assert_eq!(parsed.body, b"until-eof");
}

#[test]
fn incomplete_response_is_an_error_on_eof() {
    let mut parser = ResponseParser::new();
    assert!(parser.feed(b"HTTP/1.1 200").expect("feed").is_none());
    assert!(parser.finish().is_err());
}

#[test]
fn request_uses_full_url_with_explicit_port() {
    let url = url::Url::parse("https://reseed.example/sub/i2pseeds.su3").expect("url");
    let request =
        String::from_utf8(build_get_request(&url, url.as_str(), "https", 443)).expect("utf-8");
    assert_eq!(
        request,
        "GET https://reseed.example:443/sub/i2pseeds.su3 HTTP/1.1\r\n\
         Host: reseed.example\r\n\
         User-Agent: Wget/1.11.4\r\n\r\n"
    );
}

#[test]
fn request_brackets_ipv6_host_and_keeps_port() {
    let url = url::Url::parse("http://[200::1]:7070/").expect("url");
    let request =
        String::from_utf8(build_get_request(&url, url.as_str(), "http", 80)).expect("utf-8");
    assert_eq!(
        request,
        "GET http://[200::1]:7070/ HTTP/1.1\r\n\
         Host: [200::1]\r\n\
         User-Agent: Wget/1.11.4\r\n\r\n"
    );
}

#[test]
fn request_includes_query_and_fragment() {
    let url = url::Url::parse("https://reseed.example/i2pseeds.su3?a=1#frag").expect("url");
    let request =
        String::from_utf8(build_get_request(&url, url.as_str(), "https", 443)).expect("utf-8");
    assert!(
        request.starts_with("GET https://reseed.example:443/i2pseeds.su3?a=1#frag HTTP/1.1\r\n")
    );
}

#[test]
fn request_keeps_userinfo_from_url() {
    let url = url::Url::parse("https://user:pass@reseed.example/i2pseeds.su3").expect("url");
    let request =
        String::from_utf8(build_get_request(&url, url.as_str(), "https", 443)).expect("utf-8");
    assert_eq!(
        request,
        "GET https://user:pass@reseed.example:443/i2pseeds.su3 HTTP/1.1\r\n\
         Host: reseed.example\r\n\
         User-Agent: Wget/1.11.4\r\n\r\n"
    );

    // Пароль без пользователя `URL::to_string` не печатает
    // (`HTTP.cpp:263-269`).
    let url = url::Url::parse("https://:pass@reseed.example/").expect("url");
    let request =
        String::from_utf8(build_get_request(&url, url.as_str(), "https", 443)).expect("utf-8");
    assert!(request.starts_with("GET https://reseed.example:443/ HTTP/1.1\r\n"));
}

#[test]
fn bare_host_strips_ipv6_brackets() {
    let url = url::Url::parse("http://[200::1]:7070/").expect("url");
    assert_eq!(bare_host(&url).as_deref(), Some("200::1"));

    let url = url::Url::parse("https://8.8.8.8/").expect("url");
    assert_eq!(bare_host(&url).as_deref(), Some("8.8.8.8"));

    let url = url::Url::parse("https://reseed.example/").expect("url");
    assert_eq!(bare_host(&url).as_deref(), Some("reseed.example"));
}

#[test]
fn explicit_port_survives_scheme_switch() {
    assert_eq!(explicit_port("http://host:80/x"), Some(80));
    assert_eq!(explicit_port("https://host/x"), None);
    assert_eq!(explicit_port("http://[200::1]:7070/"), Some(7070));
    assert_eq!(explicit_port("http://[200::1]/"), None);
    assert_eq!(explicit_port("http://user:pass@host:8443/x"), Some(8443));

    // `url::Url` нормализует `:80` у `http` в `None`, а i2pd после
    // принудительной смены схемы на `https` печатает порт как был.
    let raw = "http://reseed.example:80/i2pseeds.su3";
    let url = url::Url::parse(raw).expect("url");
    assert_eq!(url.port(), None);
    let request = String::from_utf8(build_get_request(&url, raw, "https", 443)).expect("utf-8");
    assert!(request.starts_with("GET https://reseed.example:80/i2pseeds.su3 HTTP/1.1\r\n"));
}

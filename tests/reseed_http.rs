//! Тесты HTTP-обвязки reseed-сервера (`src/reseed_http.rs`).
//!
//! Парсер инкрементальный: ответ подаётся кусками, как его читает сокет
//! в `src/reseed/https.rs`. Здесь проверяются три способа framing'а тела
//! (как у `boost::beast` в `Reseeder::ReseedRequest`, `Reseed.cpp:780`).

use uu_i2p::reseed_http::{ResponseParser, decode_chunked};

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

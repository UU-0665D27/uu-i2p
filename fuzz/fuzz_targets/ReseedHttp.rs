#![no_main]

//! Фаззинг ответа reseed-сервера: HTTP-обвязка + SU3 в теле.
//!
//! Эмулирует веб-сервер целиком на уровне байтов: libfuzzer подаёт
//! «то, что сервер прислал в сокет», парсер получает это кусками
//! (размер куска — первый байт входа), а тело ответа с кодом 200
//! трактуется как SU3 и прогоняется через `process_su3` с поддельным
//! netDb. TLS здесь не нужен: `ResponseParser` — чистый разбор framing'а,
//! а сокет и `TlsStream` в `src/reseed/https.rs` только читают и
//! передают байты.
//!
//! Проверяются behavior assert'ы:
//!
//! - парсер не паникует и не отдаёт ответ больше
//!   [`uu_i2p::reseed_http::MAX_RESEED_HTTP_RESPONSE`];
//! - при `verify = true` и пустой таблице сертификатов не принимается
//!   ни один RI (неподписанное не проходит);
//! - `report.added <= report.files`, `files` ограничено входом;
//! - очистка netDb (`Mammoth's shit`) всегда обнуляет `added`;
//! - отвергнутый HTTP-ответ (не 200) не трогает netDb.

use libfuzzer_sys::fuzz_target;
use uu_i2p::reseed::{RESEED_OUTDATED_TIMEOUT, ReseedCertificates, ReseedTarget, process_su3};
use uu_i2p::reseed_http::{MAX_RESEED_HTTP_RESPONSE, ResponseParser};

/// Поддельный netDb: принимает непустые «RI», старые записи помечает по
/// первому байту (чтобы дойти до ветки очистки).
struct FakeNetDb {
    timestamps: Vec<u64>,
    clears: usize,
}

impl ReseedTarget for FakeNetDb {
    fn add_router_info(&mut self, bytes: &[u8], now_ms: u64) -> bool {
        if bytes.is_empty() {
            return false;
        }
        let old = bytes[0] & 1 == 1;
        let timestamp = if old {
            now_ms.saturating_sub(
                u64::try_from(RESEED_OUTDATED_TIMEOUT.as_millis() + 1000).unwrap_or(u64::MAX),
            )
        } else {
            now_ms
        };
        self.timestamps.push(timestamp);
        true
    }

    fn router_timestamps(&self) -> Vec<u64> {
        self.timestamps.clone()
    }

    fn floodfill_count(&self) -> usize {
        0
    }

    fn clear_router_infos(&mut self) {
        self.clears += 1;
        self.timestamps.clear();
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&chunk_size, response_bytes)) = data.split_first() else {
        return;
    };
    let chunk_size = 1 + usize::from(chunk_size % 64);

    // ---- эмуляция сервера: отдаём ответ кусками -----------------------
    let mut parser = ResponseParser::new();
    let mut response = None;
    for chunk in response_bytes.chunks(chunk_size) {
        match parser.feed(chunk) {
            Ok(Some(parsed)) => {
                response = Some(parsed);
                break;
            }
            Ok(None) => {}
            Err(_) => return,
        }
    }
    let response = response.or_else(|| parser.finish().ok());
    let Some(response) = response else {
        return;
    };
    assert!(response.body.len() <= MAX_RESEED_HTTP_RESPONSE);

    // Не 200: i2pd не разбирает тело (редиректы — отдельная ветка).
    if response.status != 200 {
        return;
    }

    // ---- тело как SU3 -------------------------------------------------
    let now_ms = 1_700_000_000_000u64;
    for verify in [false, true] {
        let mut netdb = FakeNetDb {
            timestamps: Vec::new(),
            clears: 0,
        };
        let report = process_su3(
            &response.body,
            verify,
            &ReseedCertificates::new(),
            &mut netdb,
            now_ms,
        );
        assert!(report.added <= report.files);
        assert!(report.files <= response.body.len() + 1);
        assert!(!report.cleared || report.added == 0);
        if verify {
            // Пустая таблица сертификатов не может подтвердить подпись.
            assert_eq!(report.added, 0, "неподписанный SU3 принят при verify");
        }
        if netdb.clears > 0 {
            assert_eq!(report.added, 0);
            assert!(netdb.timestamps.is_empty());
        }
    }
});

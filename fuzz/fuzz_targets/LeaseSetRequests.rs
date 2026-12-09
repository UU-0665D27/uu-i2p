#![no_main]

//! Фаззинг state machine клиентских запросов `LeaseSet2`
//! (`LeaseSetDestination::m_LeaseSetRequests`, `Destination.cpp:786-1030`).
//!
//! libfuzzer подаёт произвольную последовательность событий: начать
//! запрос, прогнать тик, отметить отправку флудфиллу, получить
//! `DatabaseSearchReply`, завершить/удалить запрос. Время монотонно
//! растёт, поэтому достижимы и дубликаты, и 17-секундный предел.
//!
//! Проверяются не только паники, но и поведение i2pd:
//!
//! - переходы вне таблицы (операция над неизвестным запросом) не меняют
//!   состояние;
//! - `Duplicate` не перезапускает запрос, `ExpiredDuplicate` удаляет;
//! - `Wait` возможен только после отправки и внутри интервала;
//! - `Failed` без запроса и после общего предела;
//! - `DatabaseSearchReply` шлёт немедленно даже после общего предела
//!   (`Destination.cpp:607`), но лимит `MAX_NUM_FLOODFILLS_PER_REQUEST`
//!   проверяется только на этом пути (`Destination.cpp:613-634`);
//! - `excluded` только растёт, `attempts` только увеличивается;
//! - `complete` идемпотентен, `destinations()` согласован с `len()`.

use std::collections::HashSet;

use libfuzzer_sys::fuzz_target;
use uu_i2p::{
    IdentHash,
    lease_set_requests::{
        LEASESET_REQUEST_TIMEOUT_MS, LeaseSetRequests, MAX_LEASESET_REQUEST_TIMEOUT_MS,
        MAX_NUM_FLOODFILLS_PER_REQUEST, NextStep, RequestOutcome,
    },
};

/// Сколько разных destination'ов разыгрывает фаззер.
const DESTINATIONS: u8 = 4;

/// Сколько разных флудфиллов разыгрывает фаззер.
const FLOODFILLS: u8 = 12;

/// Hash из одного байта: вход фаззера детерминированно даёт
/// ограниченный набор участников вместо `[u8; 32]` из входа.
const fn ident(b: u8) -> IdentHash {
    IdentHash::from_array([b; 32])
}

fuzz_target!(|data: &[u8]| {
    let mut pool = LeaseSetRequests::new();
    let mut now_ms = 0u64;
    let mut index = 0usize;

    while index + 4 <= data.len() {
        let op = data[index] % 7;
        let dest = ident(data[index + 1] % DESTINATIONS);
        let floodfill = ident(0x40 + data[index + 2] % FLOODFILLS);
        // До 24 секунд за шаг: этого хватает, чтобы пройти и
        // `LEASESET_REQUEST_TIMEOUT_MS`, и `MAX_LEASESET_REQUEST_TIMEOUT_MS`.
        let advance = u64::from(data[index + 3]) * 97;
        index += 4;
        now_ms = now_ms.saturating_add(advance);

        let before_len = pool.len();
        let before = pool.get(&dest).cloned();

        match op {
            0 => match pool.request(dest, now_ms) {
                RequestOutcome::Added => {
                    let request = pool.get(&dest).expect("Added без запроса");
                    assert_eq!(request.request_time_ms, now_ms);
                    assert_eq!(request.last_send_ms, 0);
                    assert_eq!(request.attempts, 0);
                    assert!(!request.resend_now);
                    assert!(request.excluded.is_empty());
                    assert_eq!(pool.len(), before_len + 1);
                }
                RequestOutcome::Duplicate => {
                    let was = before.as_ref().expect("Duplicate без запроса");
                    let request = pool.get(&dest).expect("Duplicate удалил запрос");
                    assert_eq!(request.request_time_ms, was.request_time_ms);
                    assert_eq!(request.attempts, was.attempts);
                    assert!(
                        now_ms
                            <= was
                                .request_time_ms
                                .saturating_add(MAX_LEASESET_REQUEST_TIMEOUT_MS)
                    );
                    assert_eq!(pool.len(), before_len);
                }
                RequestOutcome::ExpiredDuplicate => {
                    let was = before.as_ref().expect("ExpiredDuplicate без запроса");
                    assert!(
                        now_ms
                            > was
                                .request_time_ms
                                .saturating_add(MAX_LEASESET_REQUEST_TIMEOUT_MS)
                    );
                    assert!(!pool.is_pending(&dest));
                    assert_eq!(pool.len(), before_len - 1);
                }
                RequestOutcome::NotReady | RequestOutcome::NoFloodfills => {
                    panic!("LeaseSetRequests не решает про готовность destination'а");
                }
            },
            1 => match pool.next_step(&dest, now_ms) {
                NextStep::Wait => {
                    let request = pool.get(&dest).expect("Wait без запроса");
                    assert_ne!(request.last_send_ms, 0);
                    assert!(
                        now_ms
                            < request
                                .last_send_ms
                                .saturating_add(LEASESET_REQUEST_TIMEOUT_MS)
                    );
                    assert!(!request.resend_now);
                }
                NextStep::Send => {
                    let request = pool.get(&dest).expect("Send без запроса");
                    assert!(
                        request.resend_now
                            || request.last_send_ms == 0
                            || now_ms
                                >= request
                                    .last_send_ms
                                    .saturating_add(LEASESET_REQUEST_TIMEOUT_MS)
                    );
                }
                NextStep::Failed => {
                    if let Some(request) = pool.get(&dest) {
                        assert!(!request.resend_now);
                        assert!(
                            now_ms
                                >= request
                                    .request_time_ms
                                    .saturating_add(MAX_LEASESET_REQUEST_TIMEOUT_MS)
                        );
                    }
                }
            },
            2 => {
                let marked = pool.mark_sent(&dest, floodfill, now_ms);
                match &before {
                    Some(was) => {
                        let request = pool.get(&dest).expect("mark_sent удалил запрос");
                        assert!(marked);
                        assert!(request.excluded.contains(&floodfill));
                        assert!(request.excluded.len() >= was.excluded.len());
                        assert_eq!(request.attempts, was.attempts.saturating_add(1));
                        assert_eq!(request.last_send_ms, now_ms);
                        assert!(!request.resend_now);
                        assert_eq!(request.request_time_ms, was.request_time_ms);
                    }
                    None => {
                        assert!(!marked);
                        assert_eq!(pool.len(), before_len);
                    }
                }
            }
            3 => {
                let noted = pool.note_search_reply(&dest);
                match &before {
                    Some(was) => {
                        if was.excluded.len() >= MAX_NUM_FLOODFILLS_PER_REQUEST {
                            assert!(!noted);
                            let request = pool.get(&dest).expect("лимит удалил запрос");
                            assert_eq!(request.last_send_ms, was.last_send_ms);
                            assert_eq!(request.resend_now, was.resend_now);
                        } else {
                            assert!(noted);
                            // i2pd по search reply шлёт сразу и общий
                            // предел не проверяет.
                            assert_eq!(pool.next_step(&dest, now_ms), NextStep::Send);
                        }
                    }
                    None => assert!(!noted),
                }
            }
            4 => {
                let completed = pool.complete(&dest);
                assert_eq!(completed, before.is_some());
                assert!(!pool.is_pending(&dest));
                assert!(!pool.complete(&dest), "complete идемпотентен");
            }
            5 => {
                let removed = pool.remove(&dest);
                assert_eq!(removed.is_some(), before.is_some());
                assert!(!pool.is_pending(&dest));
                if let (Some(removed), Some(was)) = (removed, before.as_ref()) {
                    assert_eq!(removed.request_time_ms, was.request_time_ms);
                    assert_eq!(removed.attempts, was.attempts);
                }
            }
            _ => {
                // Переход вне таблицы: перебор активных запросов ничего
                // не меняет и согласован с `len()`/`is_empty()`.
                assert_eq!(pool.is_empty(), pool.len() == 0);
                let mut seen = HashSet::new();
                for key in pool.destinations() {
                    assert!(seen.insert(key), "destinations() повторил ключ");
                    assert!(pool.get(&key).is_some());
                }
                assert_eq!(seen.len(), pool.len());
                assert_eq!(pool.len(), before_len);
            }
        }
    }
});

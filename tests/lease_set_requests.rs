//! Тесты state machine клиентских запросов `LeaseSet2`
//! ([`uu_i2p::lease_set_requests`]).
//!
//! Эталон — `LeaseSetDestination::m_LeaseSetRequests`
//! (`libi2pd/Destination.cpp:786-1030`): регистрация/дубликаты,
//! интервал 1200 мс, общий предел 17 с, лимит 7 флудфиллов только на
//! пути `DatabaseSearchReply`.

use uu_i2p::{
    IdentHash,
    lease_set_requests::{
        LEASESET_REQUEST_TIMEOUT_MS, LeaseSetRequests, MAX_LEASESET_REQUEST_TIMEOUT_MS,
        MAX_NUM_FLOODFILLS_PER_REQUEST, NextStep, RequestOutcome,
    },
};

const fn ident(b: u8) -> IdentHash {
    IdentHash::from_array([b; 32])
}

fn floodfill(n: u8) -> IdentHash {
    ident(0x80 + n)
}

#[test]
fn request_is_added_once_and_duplicate_keeps_state() {
    let mut requests = LeaseSetRequests::new();
    let dest = ident(1);
    let now = 1_000;

    assert_eq!(requests.request(dest, now), RequestOutcome::Added);
    assert!(requests.is_pending(&dest));
    let request = requests.get(&dest).expect("запрос");
    assert_eq!(request.request_time_ms, now);
    assert_eq!(request.last_send_ms, 0);
    assert_eq!(request.attempts, 0);
    assert!(!request.resend_now);
    assert!(request.excluded.is_empty());

    assert!(requests.mark_sent(&dest, floodfill(1), now + 10));
    // Дубликат не перезапускает запрос: время создания и счётчик
    // попыток остаются прежними (i2pd только добавляет callback).
    assert_eq!(requests.request(dest, now + 500), RequestOutcome::Duplicate);
    let request = requests.get(&dest).expect("запрос");
    assert_eq!(request.request_time_ms, now);
    assert_eq!(request.attempts, 1);
    assert!(request.excluded.contains(&floodfill(1)));
    assert_eq!(requests.len(), 1);
}

#[test]
fn duplicate_past_max_timeout_is_dropped() {
    let mut requests = LeaseSetRequests::new();
    let dest = ident(2);
    let now = 5_000;

    assert_eq!(requests.request(dest, now), RequestOutcome::Added);
    // i2pd: `ts > requestTime + MAX_LEASESET_REQUEST_TIMEOUT` — на
    // самой границе запрос ещё считается живым (`Destination.cpp:902`).
    assert_eq!(
        requests.request(dest, now + MAX_LEASESET_REQUEST_TIMEOUT_MS),
        RequestOutcome::Duplicate
    );
    assert_eq!(
        requests.request(dest, now + MAX_LEASESET_REQUEST_TIMEOUT_MS + 1),
        RequestOutcome::ExpiredDuplicate
    );
    assert!(!requests.is_pending(&dest));
    assert!(requests.is_empty());
}

#[test]
fn next_step_waits_between_attempts_and_fails_past_max() {
    let mut requests = LeaseSetRequests::new();
    let dest = ident(3);
    let now = 10_000;

    assert_eq!(requests.request(dest, now), RequestOutcome::Added);
    assert_eq!(requests.next_step(&dest, now), NextStep::Send);
    assert!(requests.mark_sent(&dest, floodfill(1), now));

    // До интервала — ждём, на границе — снова можно слать.
    assert_eq!(
        requests.next_step(&dest, now + LEASESET_REQUEST_TIMEOUT_MS - 1),
        NextStep::Wait
    );
    assert_eq!(
        requests.next_step(&dest, now + LEASESET_REQUEST_TIMEOUT_MS),
        NextStep::Send
    );

    // Таймер проверяет общий предел; на границе i2pd считает запрос
    // проваленным (`Destination.cpp:983`).
    assert_eq!(
        requests.next_step(&dest, now + MAX_LEASESET_REQUEST_TIMEOUT_MS - 1),
        NextStep::Send
    );
    assert_eq!(
        requests.next_step(&dest, now + MAX_LEASESET_REQUEST_TIMEOUT_MS),
        NextStep::Failed
    );
}

#[test]
fn next_step_on_unknown_destination_is_failed() {
    let requests = LeaseSetRequests::new();
    assert_eq!(requests.next_step(&ident(4), 0), NextStep::Failed);
}

#[test]
fn search_reply_resends_immediately_even_past_max_timeout() {
    let mut requests = LeaseSetRequests::new();
    let dest = ident(5);
    let now = 20_000;

    assert_eq!(requests.request(dest, now), RequestOutcome::Added);
    assert!(requests.mark_sent(&dest, floodfill(1), now));
    let past = now + MAX_LEASESET_REQUEST_TIMEOUT_MS;
    assert_eq!(requests.next_step(&dest, past), NextStep::Failed);

    // i2pd `HandleDatabaseSearchReplyMessage` зовёт
    // `SendNextLeaseSetRequest` напрямую, а тот общий предел не
    // проверяет (`Destination.cpp:607,613-634`).
    assert!(requests.note_search_reply(&dest));
    assert_eq!(requests.next_step(&dest, past), NextStep::Send);
    assert_eq!(requests.get(&dest).expect("запрос").last_send_ms, 0);
}

#[test]
fn search_reply_respects_floodfill_limit_only_on_its_path() {
    let mut requests = LeaseSetRequests::new();
    let dest = ident(6);
    let mut now = 30_000;

    assert_eq!(requests.request(dest, now), RequestOutcome::Added);
    for n in 0..u8::try_from(MAX_NUM_FLOODFILLS_PER_REQUEST).expect("7 флудфиллов") {
        assert_eq!(requests.next_step(&dest, now), NextStep::Send);
        assert!(requests.mark_sent(&dest, floodfill(n), now));
        now += LEASESET_REQUEST_TIMEOUT_MS;
    }
    assert_eq!(
        requests.get(&dest).expect("запрос").excluded.len(),
        MAX_NUM_FLOODFILLS_PER_REQUEST
    );
    // Путь таймера лимит не проверяет: i2pd продолжает слать, пока не
    // выйдет 17 секунд (`Destination.cpp:985-995`).
    assert!(now < 30_000 + MAX_LEASESET_REQUEST_TIMEOUT_MS);
    assert_eq!(requests.next_step(&dest, now), NextStep::Send);

    // На лимите search reply завершает запрос, не трогая состояние.
    let before = requests.get(&dest).expect("запрос").clone();
    assert!(!requests.note_search_reply(&dest));
    let after = requests.get(&dest).expect("запрос");
    assert_eq!(after.last_send_ms, before.last_send_ms);
    assert_eq!(after.resend_now, before.resend_now);
    assert_eq!(after.attempts, before.attempts);
}

#[test]
fn unknown_destination_operations_do_not_change_state() {
    let mut requests = LeaseSetRequests::new();
    let known = ident(7);
    let unknown = ident(8);
    assert_eq!(requests.request(known, 100), RequestOutcome::Added);

    assert!(!requests.mark_sent(&unknown, floodfill(1), 200));
    assert!(!requests.note_search_reply(&unknown));
    assert!(!requests.complete(&unknown));
    assert!(requests.remove(&unknown).is_none());
    assert_eq!(requests.len(), 1);
    assert!(requests.is_pending(&known));

    let request = requests.get(&known).expect("запрос");
    assert_eq!(request.last_send_ms, 0);
    assert_eq!(request.attempts, 0);
    assert!(!request.resend_now);
}

#[test]
fn complete_and_remove_are_idempotent() {
    let mut requests = LeaseSetRequests::new();
    let dest = ident(9);
    assert_eq!(requests.request(dest, 1), RequestOutcome::Added);
    assert!(requests.mark_sent(&dest, floodfill(1), 1));

    assert!(requests.complete(&dest));
    assert!(!requests.complete(&dest));
    assert!(requests.is_empty());

    assert_eq!(requests.request(dest, 2), RequestOutcome::Added);
    let removed = requests.remove(&dest).expect("запрос");
    assert_eq!(removed.request_time_ms, 2);
    assert_eq!(removed.attempts, 0);
    assert!(!requests.mark_sent(&dest, floodfill(2), 3));
    assert!(!requests.note_search_reply(&dest));
}

#[test]
fn destinations_iterator_matches_len() {
    let mut requests = LeaseSetRequests::new();
    assert!(requests.is_empty());
    for n in 0..3 {
        assert_eq!(
            requests.request(ident(n), u64::from(n)),
            RequestOutcome::Added
        );
    }
    let keys: Vec<IdentHash> = requests.destinations().collect();
    assert_eq!(keys.len(), requests.len());
    assert_eq!(keys.len(), 3);
    for key in keys {
        assert!(requests.get(&key).is_some());
    }
}

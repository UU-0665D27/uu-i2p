//! Тесты троттлинга входящих `*TunnelBuild` (i2pd `I2NPMessagesHandler`).

use uu_i2p::i2np::I2npMessageType;
use uu_i2p::i2np_throttle::{
    MAX_NUM_DROPPED_TUNNEL_BUILD_MESSAGES, MAX_NUM_THROTTLED_TUNNEL_BUILD_MESSAGES,
    TUNNEL_BUILD_MESSAGES_MIN_INTERVAL_MS, TunnelBuildDecision, TunnelBuildThrottle,
    is_throttled_build,
};

/// Сколько сообщений окно пропускает всего: первое + разрешённые сверх него.
const FORWARDS_PER_WINDOW: u32 = 1 + MAX_NUM_THROTTLED_TUNNEL_BUILD_MESSAGES;

fn forward(throttle: &mut TunnelBuildThrottle, now_ms: u64) {
    assert_eq!(
        throttle.put(now_ms).decision,
        TunnelBuildDecision::Forward,
        "ожидали Forward в {now_ms}"
    );
}

fn drop_at(throttle: &mut TunnelBuildThrottle, now_ms: u64) {
    assert_eq!(
        throttle.put(now_ms).decision,
        TunnelBuildDecision::Drop,
        "ожидали Drop в {now_ms}"
    );
}

#[test]
fn first_message_is_forwarded() {
    let mut throttle = TunnelBuildThrottle::new();
    let outcome = throttle.put(1_000);
    assert_eq!(outcome.decision, TunnelBuildDecision::Forward);
    assert_eq!(outcome.dropped_since_last_report, 0);
}

#[test]
fn zero_timestamp_keeps_window_closed() {
    // i2pd: `m_LastTunnelBuildMessageTimestamp == 0` означает «сообщений
    // ещё не было» (`I2NPProtocol.cpp:541`). Нулевой момент возможен
    // только в начале монотонных часов, и тогда окно не открывается:
    // каждое следующее сообщение снова проходит как первое.
    let mut throttle = TunnelBuildThrottle::new();
    for _ in 0..10 {
        forward(&mut throttle, 0);
    }
    assert_eq!(throttle.dropped(), 0);
}

#[test]
fn window_lets_one_plus_throttled_through() {
    let mut throttle = TunnelBuildThrottle::new();
    let ts = 50_000;
    for _ in 0..FORWARDS_PER_WINDOW {
        forward(&mut throttle, ts);
    }
    drop_at(&mut throttle, ts);
    drop_at(&mut throttle, ts);
}

#[test]
fn window_boundary_is_strictly_greater_than_interval() {
    // i2pd: `ts > last + 500` (строго). Окно отсчитывается от
    // последнего сообщения, поэтому после Drop в `last + 500` новое
    // окно открывается только на `last + 501`.
    let mut throttle = TunnelBuildThrottle::new();
    let start = 10_000;
    for _ in 0..FORWARDS_PER_WINDOW {
        forward(&mut throttle, start);
    }
    drop_at(&mut throttle, start + TUNNEL_BUILD_MESSAGES_MIN_INTERVAL_MS);
    // `last` после Drop — `start + 500`, поэтому окно закрыто до
    // `start + 1001`.
    forward(
        &mut throttle,
        start + 2 * TUNNEL_BUILD_MESSAGES_MIN_INTERVAL_MS + 1,
    );
}

#[test]
fn drop_does_not_extend_window_forever() {
    // Каждое отброшенное сообщение обновляет `last`, как в i2pd: окно
    // отсчитывается от последнего build-сообщения, а не от первого.
    let mut throttle = TunnelBuildThrottle::new();
    let start = 1_000;
    for _ in 0..FORWARDS_PER_WINDOW {
        forward(&mut throttle, start);
    }
    drop_at(&mut throttle, start);
    // Отсчёт идёт от `start`, а не от начала окна: через 500 мс от
    // последнего сообщения — снова Forward.
    forward(
        &mut throttle,
        start + TUNNEL_BUILD_MESSAGES_MIN_INTERVAL_MS + 1,
    );
}

#[test]
fn dropped_messages_are_reported_once_on_reset() {
    let mut throttle = TunnelBuildThrottle::new();
    let start = 5_000;
    for _ in 0..FORWARDS_PER_WINDOW {
        forward(&mut throttle, start);
    }
    for _ in 0..3 {
        drop_at(&mut throttle, start);
    }
    assert_eq!(throttle.dropped(), 3);
    let outcome = throttle.put(start + TUNNEL_BUILD_MESSAGES_MIN_INTERVAL_MS + 1);
    assert_eq!(outcome.decision, TunnelBuildDecision::Forward);
    assert_eq!(
        outcome.dropped_since_last_report, 3,
        "i2pd логирует число отброшенных при сбросе окна"
    );
    assert_eq!(throttle.dropped(), 0, "счётчик сброшен");
}

#[test]
fn window_resets_after_too_many_drops() {
    let mut throttle = TunnelBuildThrottle::new();
    let start = 7_000;
    for _ in 0..FORWARDS_PER_WINDOW {
        forward(&mut throttle, start);
    }
    // Больше тысячи отброшенных — окно сбрасывается принудительно,
    // иначе непрерывный поток залип бы навсегда.
    for _ in 0..=MAX_NUM_DROPPED_TUNNEL_BUILD_MESSAGES {
        drop_at(&mut throttle, start);
    }
    let outcome = throttle.put(start);
    assert_eq!(
        outcome.decision,
        TunnelBuildDecision::Forward,
        "после >1000 отброшенных окно сбрасывается"
    );
    assert_eq!(
        outcome.dropped_since_last_report,
        MAX_NUM_DROPPED_TUNNEL_BUILD_MESSAGES + 1
    );
}

#[test]
fn separate_sessions_do_not_share_counters() {
    let mut first = TunnelBuildThrottle::new();
    let mut second = TunnelBuildThrottle::new();
    let start = 9_000;
    for _ in 0..FORWARDS_PER_WINDOW {
        forward(&mut first, start);
    }
    drop_at(&mut first, start);
    // Вторая «сессия» начинает своё окно.
    forward(&mut second, start);
}

#[test]
fn throttled_types_match_i2pd() {
    for message_type in [
        I2npMessageType::ShortTunnelBuild,
        I2npMessageType::TunnelBuild,
        I2npMessageType::VariableTunnelBuild,
    ] {
        assert!(is_throttled_build(message_type), "{message_type:?}");
    }
    for message_type in [
        I2npMessageType::ShortTunnelBuildReply,
        I2npMessageType::TunnelBuildReply,
        I2npMessageType::VariableTunnelBuildReply,
        I2npMessageType::TunnelData,
        I2npMessageType::TunnelGateway,
        I2npMessageType::DatabaseStore,
    ] {
        assert!(!is_throttled_build(message_type), "{message_type:?}");
    }
}

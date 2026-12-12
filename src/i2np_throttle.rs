//! Троттлинг входящих `*TunnelBuild` (i2pd `I2NPMessagesHandler`,
//! `libi2pd/I2NPProtocol.h:300-316`, `I2NPProtocol.cpp:526-573`).
//!
//! Зачем это нужно для бана: чужие роутеры шлют build-запросы пачками,
//! а i2pd, обрабатывая каждый, тратит CPU на проверку записей и ответ.
//! `orignal` прямо говорит, что за поток транзитных запросов Java-роутер
//! банит на короткое время (см. `notes/ban-reasons.md`, п. 4). Поэтому
//! входящие `ShortTunnelBuild`/`TunnelBuild`/`VariableTunnelBuild`
//! проходят через один счётчик на **сессию** (в i2pd
//! `m_Handler` — поле `NTCP2Session`/`SSU2Session`, `NTCP2.h:248`,
//! `SSU2Session.h:405`):
//!
//! - первое сообщение и всё, что пришло позже
//!   [`TUNNEL_BUILD_MESSAGES_MIN_INTERVAL_MS`] после предыдущего,
//!   обрабатывается, счётчики сбрасываются;
//! - внутри окна пропускается не больше
//!   [`MAX_NUM_THROTTLED_TUNNEL_BUILD_MESSAGES`] сообщений;
//! - остальные **отбрасываются** и считаются в
//!   [`MAX_NUM_DROPPED_TUNNEL_BUILD_MESSAGES`]; когда накопилось больше
//!   тысячи, окно принудительно сбрасывается (в i2pd — чтобы не
//!   залипнуть навсегда, если поток не прекращается).
//!
//! Шов: [`TunnelBuildThrottle`] — чистая структура без I/O и часов;
//! вызывающий передаёт `now_ms` сам. Фаззинг-цель
//! `fuzz/fuzz_targets/TunnelBuildThrottle.rs` гоняет произвольную
//! последовательность времён и проверяет инварианты окна.
//!
//! Время в i2pd — `GetMonotonicMilliseconds`; у нас
//! [`Clock::now_monotonic_ms`](crate::router::Clock::now_monotonic_ms)
//! (в тестах — `FakeClock`). Как и в i2pd, это монотонные миллисекунды:
//! окно не должно зависеть от перевода системных часов.

/// Минимальный интервал между «окнами» build-сообщений, мс
/// (`TUNNEL_BUILD_MESSAGES_MIN_INTERVAL`, `I2NPProtocol.h:300`).
pub const TUNNEL_BUILD_MESSAGES_MIN_INTERVAL_MS: u64 = 500;

/// Сколько сообщений пропускается сверх первого в окне
/// (`MAX_NUM_THROTTLED_TUNNEL_BUILD_MESSAGES`, `I2NPProtocol.h:301`).
pub const MAX_NUM_THROTTLED_TUNNEL_BUILD_MESSAGES: u32 = 5;

/// Порог отброшенных сообщений, после которого окно сбрасывается
/// (`MAX_NUM_DROPPED_TUNNEL_BUILD_MESSAGES`, `I2NPProtocol.h:302`).
pub const MAX_NUM_DROPPED_TUNNEL_BUILD_MESSAGES: u32 = 1000;

/// Что делать с очередным build-сообщением.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelBuildDecision {
    /// Отдать в обработку (i2pd `HandleI2NPMessage`).
    Forward,
    /// Отбросить (i2pd просто не вызывает `HandleI2NPMessage`).
    Drop,
}

/// Решение [`TunnelBuildThrottle::put`] вместе с «долгом» по логу.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelBuildOutcome {
    /// Пропустить или отбросить.
    pub decision: TunnelBuildDecision,
    /// Сколько сообщений было отброшено с прошлого сброса окна.
    ///
    /// i2pd пишет их число в `warn` в момент сброса
    /// (`I2NPProtocol.cpp:547-551`). Ненулевое значение — повод
    /// залогировать и здесь.
    pub dropped_since_last_report: u32,
}

/// Счётчик build-сообщений одной сессии.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TunnelBuildThrottle {
    /// Когда пришло предыдущее build-сообщение (0 — ещё ни одного).
    last_ms: u64,
    /// Сколько пропущено сверх первого в текущем окне.
    throttled: u32,
    /// Сколько отброшено с прошлого сброса окна.
    dropped: u32,
}

impl TunnelBuildThrottle {
    /// Новый счётчик (окно ещё не открыто).
    #[must_use]
    pub const fn new() -> Self {
        Self {
            last_ms: 0,
            throttled: 0,
            dropped: 0,
        }
    }

    /// Учитывает очередное `*TunnelBuild`, пришедшее в `now_ms`.
    ///
    /// Возвращает решение и счётчик отброшенных с прошлого сброса.
    pub const fn put(&mut self, now_ms: u64) -> TunnelBuildOutcome {
        // `m_LastTunnelBuildMessageTimestamp + TUNNEL_BUILD_MESSAGES_MIN_INTERVAL`
        // в C++ — сложение `uint64_t` по модулю 2^64, поэтому
        // `wrapping_add`, а не насыщение (i2pd `I2NPProtocol.cpp:542`).
        let window_over = self.last_ms == 0
            || now_ms
                > self
                    .last_ms
                    .wrapping_add(TUNNEL_BUILD_MESSAGES_MIN_INTERVAL_MS)
            || self.dropped > MAX_NUM_DROPPED_TUNNEL_BUILD_MESSAGES;
        if window_over {
            let reported = self.dropped;
            self.throttled = 0;
            self.dropped = 0;
            self.last_ms = now_ms;
            return TunnelBuildOutcome {
                decision: TunnelBuildDecision::Forward,
                dropped_since_last_report: reported,
            };
        }
        let decision = if self.throttled < MAX_NUM_THROTTLED_TUNNEL_BUILD_MESSAGES {
            self.throttled += 1;
            TunnelBuildDecision::Forward
        } else {
            self.dropped = self.dropped.saturating_add(1);
            TunnelBuildDecision::Drop
        };
        self.last_ms = now_ms;
        TunnelBuildOutcome {
            decision,
            dropped_since_last_report: 0,
        }
    }

    /// Сколько сообщений отброшено в текущем окне (для тестов).
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }
}

/// Относится ли тип I2NP к троттлингу build-сообщений.
///
/// i2pd группирует ровно эти три типа (`I2NPProtocol.cpp:536-538`).
/// Ответы (`*TunnelBuildReply`) не троттлятся: их ждёт наш пул.
#[must_use]
pub const fn is_throttled_build(message_type: crate::i2np::I2npMessageType) -> bool {
    use crate::i2np::I2npMessageType;
    matches!(
        message_type,
        I2npMessageType::ShortTunnelBuild
            | I2npMessageType::TunnelBuild
            | I2npMessageType::VariableTunnelBuild
    )
}

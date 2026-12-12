#![no_main]

//! Фаззинг троттлинга входящих `*TunnelBuild`
//! (`I2NPMessagesHandler::PutNextMessage`, `libi2pd/I2NPProtocol.cpp:526-573`).
//!
//! Вход — произвольная последовательность моментов времени (по 8 байт,
//! big-endian; хвост короче 8 байт отбрасывается). i2pd берёт время из
//! `GetMonotonicMilliseconds`, то есть последовательность **не убывает**;
//! поэтому вход отображается в ближайшую неубывающую
//! (`now = max(now, previous)`). Любую неубывающую последовательность
//! libfuzzer может подать напрямую, так что это не сужает домен, а
//! воспроизводит реальные часы.
//!
//! Цель гоняет вход через [`TunnelBuildThrottle`] и проверяет инварианты
//! окна, а не только отсутствие паник:
//!
//! - в одном окне (не больше 500 мс после предыдущего сообщения)
//!   пропускается не больше `1 + MAX_NUM_THROTTLED` сообщений;
//! - `Drop` возможен только когда окно уже пропустило все разрешённые
//!   сообщения, и не несёт «долга» по логу;
//! - после окна (`ts > last + 500`, сложение по модулю 2^64 как в C++)
//!   или принудительного сброса (`dropped > 1000`) снова `Forward`, а
//!   счётчик отброшенных уходит в `dropped_since_last_report` ровно один
//!   раз.

use libfuzzer_sys::fuzz_target;
use uu_i2p::i2np_throttle::{
    MAX_NUM_THROTTLED_TUNNEL_BUILD_MESSAGES, TUNNEL_BUILD_MESSAGES_MIN_INTERVAL_MS,
    TunnelBuildDecision, TunnelBuildThrottle,
};

/// Всего пропусков в одном окне: первое сообщение + разрешённые сверх него.
const FORWARDS_PER_WINDOW: u32 = 1 + MAX_NUM_THROTTLED_TUNNEL_BUILD_MESSAGES;

fuzz_target!(|data: &[u8]| {
    let mut throttle = TunnelBuildThrottle::new();
    // Последний момент, поданный в `put`; 0 — «сообщений ещё не было»
    // (так же, как `m_LastTunnelBuildMessageTimestamp` в i2pd).
    let mut last_ms = 0_u64;
    // Максимум уже поданных моментов: монотонные часы не откатываются.
    let mut clock_ms = 0_u64;
    let mut forwarded_in_window = 0_u32;

    for chunk in data.chunks_exact(8) {
        let raw_ms = u64::from_be_bytes(chunk.try_into().expect("8 bytes"));
        // `GetMonotonicMilliseconds` не убывает; отображаем вход в
        // ближайшую неубывающую последовательность.
        let now_ms = raw_ms.max(clock_ms);
        clock_ms = now_ms;

        let outcome = throttle.put(now_ms);

        // Условие нового окна — дословно из `I2NPProtocol.cpp:542-544`:
        // `!last || ts > last + 500 || dropped > 1000`. Сложение —
        // `uint64_t` по модулю 2^64. Принудительный сброс по числу
        // отброшенных виден по непустому `dropped_since_last_report`
        // (он ненулевой только на сбросе и сбрасывается в 0 сразу).
        let window_reset = last_ms == 0
            || now_ms > last_ms.wrapping_add(TUNNEL_BUILD_MESSAGES_MIN_INTERVAL_MS)
            || outcome.dropped_since_last_report > 0;
        if window_reset {
            forwarded_in_window = 0;
        }

        match outcome.decision {
            TunnelBuildDecision::Forward => {
                forwarded_in_window += 1;
                assert!(
                    forwarded_in_window <= FORWARDS_PER_WINDOW,
                    "окно пропустило больше {FORWARDS_PER_WINDOW} сообщений"
                );
            }
            TunnelBuildDecision::Drop => {
                assert_eq!(
                    forwarded_in_window, FORWARDS_PER_WINDOW,
                    "Drop до исчерпания разрешённых пропусков"
                );
                assert_eq!(
                    outcome.dropped_since_last_report, 0,
                    "сброс окна не может происходить на Drop"
                );
            }
        }
        last_ms = now_ms;
    }
});

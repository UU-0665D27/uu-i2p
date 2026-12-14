#![no_main]

//! Фаззинг сборки I2NP из фрагментов tunnel-сообщения
//! ([`FragmentReassembler`], зеркало `TunnelEndpoint` из
//! `TunnelEndpoint.cpp`).
//!
//! Вход — произвольный payload расшифрованного tunnel-сообщения: из него
//! [`build_plain_tunnel_message`] делает валидное сообщение (сверяет
//! checksum), затем оно подаётся в [`FragmentReassembler::accept`].
//! Время тоже приходит из входа, чтобы фаззер гонял `cleanup`.
//!
//! Behavior assert'ы (не только отсутствие паник):
//!
//! - сборщик не отдаёт сообщение больше
//!   [`MAX_REASSEMBLED_MESSAGE_SIZE`] — как `len + size <
//!   I2NP_MAX_MESSAGE_SIZE` в `ConcatFollowOnFragment`
//!   (`TunnelEndpoint.cpp:206-213`);
//! - один и тот же вход даёт один и тот же набор блоков (нет скрытого
//!   состояния/случайности в разборе);
//! - `cleanup(now)` идемпотентен, а `now + timeout` гарантированно
//!   освобождает все незавершённые сообщения (`TunnelEndpoint::Cleanup`,
//!   `:356-377`);
//! - `partial_len` никогда не уменьшается сам по себе: сборка удаляет
//!   ровно те записи, которые отдала.

use libfuzzer_sys::fuzz_target;

use uu_i2p::tunnel_fragments::{
    TUNNEL_DATA_MAX_PAYLOAD_SIZE, TunnelMessageBlock, build_plain_tunnel_message,
};
use uu_i2p::tunnel_reassembly::{
    FragmentReassembler, MAX_REASSEMBLED_MESSAGE_SIZE, PARTIAL_MESSAGE_EXPIRATION_MS,
};

/// Ограничивает `now_ms` так, чтобы `now + timeout + 1` не переполнялся
/// (иначе `saturating_add` в `cleanup` держит запись вечно).
const MAX_NOW_MS: u64 = u64::MAX / 4;

fn now_from(data: &[u8]) -> u64 {
    let mut bytes = [0u8; 8];
    let take = data.len().min(8);
    bytes[..take].copy_from_slice(&data[..take]);
    u64::from_le_bytes(bytes) % MAX_NOW_MS
}

fuzz_target!(|data: &[u8]| {
    let payload_len = data.len().min(TUNNEL_DATA_MAX_PAYLOAD_SIZE);
    let payload = &data[..payload_len];
    let now_ms = now_from(data);
    // Валидный tunnel-payload: разбор не спотыкается на checksum, а
    // фаззер управляет структурой фрагментов.
    let Ok(message) = build_plain_tunnel_message(payload, &mut rand::rng()) else {
        return;
    };

    let mut first = FragmentReassembler::new();
    let delivered: Vec<TunnelMessageBlock> = first.accept(&message, now_ms).expect("valid message");

    let mut second = FragmentReassembler::new();
    let again = second
        .accept(&message, now_ms)
        .expect("valid message, second run");
    assert_eq!(
        delivered, again,
        "разбор и сборка должны быть детерминированы"
    );
    assert_eq!(first.partial_len(), second.partial_len());

    for block in &delivered {
        assert!(
            block.message.len() <= MAX_REASSEMBLED_MESSAGE_SIZE,
            "собранное сообщение больше предела: {}",
            block.message.len()
        );
    }

    // `Cleanup`: пока не истёк срок, ничего не выбрасывается.
    assert_eq!(first.cleanup(now_ms), 0, "cleanup не должен трогать свежее");
    assert_eq!(first.cleanup(now_ms), 0, "cleanup идемпотентен");

    // Через `timeout + 1` незавершённых записей быть не может.
    let expired_at = now_ms + PARTIAL_MESSAGE_EXPIRATION_MS + 1;
    let before = first.partial_len();
    let removed = first.cleanup(expired_at);
    assert_eq!(removed, before, "cleanup сообщает ровно число удалённых");
    assert_eq!(
        first.partial_len(),
        0,
        "все незавершённые сообщения истекли"
    );
});

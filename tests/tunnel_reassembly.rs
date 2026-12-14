//! Тесты сборки I2NP из фрагментов tunnel-сообщения
//! (`FragmentReassembler`, зеркало `TunnelEndpoint::HandleFollowOnFragment`
//! и `Cleanup` из `TunnelEndpoint.cpp`).

#[cfg(test)]
mod tests {
    use sha2::{Digest, Sha256};
    use uu_i2p::tunnel_fragments::{
        Delivery, FOLLOW_ON_HEADER_SIZE, MAX_FRAGMENT_NUMBER, TUNNEL_DATA_MAX_PAYLOAD_SIZE,
        build_plain_tunnel_message,
    };
    use uu_i2p::tunnel_messages::TunnelDataBody;
    use uu_i2p::tunnel_reassembly::{
        FragmentReassembler, MAX_REASSEMBLED_MESSAGE_SIZE, PARTIAL_MESSAGE_EXPIRATION_MS,
    };

    /// Сколько байт данных влезает в один фрагмент.
    const MAX_FRAGMENT_DATA: usize = TUNNEL_DATA_MAX_PAYLOAD_SIZE - FOLLOW_ON_HEADER_SIZE;

    fn sha4(payload: &[u8], iv: &[u8; 16]) -> [u8; 4] {
        let mut h = Sha256::new();
        h.update(payload);
        h.update(iv);
        let d = h.finalize();
        [d[0], d[1], d[2], d[3]]
    }

    /// Tunnel-сообщение из готового payload без шифрования.
    fn message(payload: &[u8]) -> TunnelDataBody {
        assert!(payload.len() <= TUNNEL_DATA_MAX_PAYLOAD_SIZE);
        let start = 1008 - payload.len();
        let mut enc = Box::new([0x55u8; 1008]);
        enc[start - 1] = 0;
        enc[start..].copy_from_slice(payload);
        let iv = [7u8; 16];
        enc[..4].copy_from_slice(&sha4(payload, &iv));
        TunnelDataBody {
            tunnel_id: 0,
            iv,
            encrypted: enc,
        }
    }

    /// Заголовок первого фрагмента: `flag(1) + msg_id(4) + size(2)`.
    ///
    /// Как `FragmentedMessageHeader` в `TunnelMessageBlock`-разборе
    /// i2pd (`TunnelEndpoint.cpp:128-158`).
    fn first_fragment(msg_id: u32, data: &[u8]) -> Vec<u8> {
        let size = u16::try_from(data.len()).expect("fragment fits u16");
        let mut p = vec![0x08];
        p.extend_from_slice(&msg_id.to_be_bytes());
        p.extend_from_slice(&size.to_be_bytes());
        p.extend_from_slice(data);
        p
    }

    /// Продолжение: `flag(1) + msg_id(4) + size(2)`.
    fn follow_on(msg_id: u32, fragment_num: u8, is_last: bool, data: &[u8]) -> Vec<u8> {
        let size = u16::try_from(data.len()).expect("fragment fits u16");
        let mut p = vec![0x80 | (fragment_num << 1) | u8::from(is_last)];
        p.extend_from_slice(&msg_id.to_be_bytes());
        p.extend_from_slice(&size.to_be_bytes());
        p.extend_from_slice(data);
        p
    }

    #[test]
    fn unfragmented_message_is_delivered_immediately() {
        let mut r = FragmentReassembler::new();
        let blocks = r
            .accept(&message(&[0x00, 0x00, 0x02, 0xAA, 0xBB]), 1_000)
            .expect("accept");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].delivery, Delivery::Local);
        assert_eq!(blocks[0].message, vec![0xAA, 0xBB]);
        assert_eq!(r.partial_len(), 0);
    }

    #[test]
    fn out_of_order_fragments_are_assembled() {
        let mut r = FragmentReassembler::new();
        let msg_id = 0x0102_0304;
        // Первый приходит последним по сети, последний — первым.
        let first = r
            .accept(&message(&first_fragment(msg_id, &[1, 2])), 1_000)
            .expect("first");
        assert_eq!(first, Vec::new());
        let last = r
            .accept(&message(&follow_on(msg_id, 2, true, &[5, 6])), 1_001)
            .expect("last");
        assert!(last.is_empty(), "ещё нет фрагмента 1");
        let middle = r
            .accept(&message(&follow_on(msg_id, 1, false, &[3, 4])), 1_002)
            .expect("middle");
        assert_eq!(middle.len(), 1);
        assert_eq!(middle[0].message, vec![1, 2, 3, 4, 5, 6]);
        assert_eq!(r.partial_len(), 0);
    }

    #[test]
    fn duplicate_first_fragment_is_ignored() {
        let mut r = FragmentReassembler::new();
        let msg_id = 7;
        let payload = first_fragment(msg_id, &[1]);
        r.accept(&message(&payload), 1_000).expect("first");
        r.accept(&message(&payload), 1_001).expect("duplicate");
        assert!(r.has_partial(msg_id));
        assert_eq!(r.partial_len(), 1, "вторая копия не создаёт запись");
    }

    #[test]
    fn orphan_follow_on_is_ignored() {
        let mut r = FragmentReassembler::new();
        let blocks = r
            .accept(&message(&follow_on(9, 1, true, &[1, 2, 3])), 1_000)
            .expect("orphan");
        assert_eq!(blocks, Vec::new());
        assert_eq!(r.partial_len(), 0, "без первого фрагмента запись не нужна");
    }

    #[test]
    fn duplicate_follow_on_is_ignored() {
        let mut r = FragmentReassembler::new();
        let msg_id = 11;
        r.accept(&message(&first_fragment(msg_id, &[1])), 1_000)
            .expect("first");
        r.accept(&message(&follow_on(msg_id, 1, false, &[2])), 1_001)
            .expect("one");
        // Повтор того же номера не должен ни дублировать данные, ни
        // помечать сообщение завершённым.
        let blocks = r
            .accept(&message(&follow_on(msg_id, 1, true, &[9])), 1_002)
            .expect("duplicate");
        assert_eq!(blocks, Vec::new());
        assert!(r.has_partial(msg_id));
    }

    #[test]
    fn oversize_reassembly_is_dropped_like_i2pd() {
        let mut r = FragmentReassembler::new();
        let msg_id = 0x55;
        r.accept(
            &message(&first_fragment(msg_id, &[0; MAX_FRAGMENT_DATA])),
            1_000,
        )
        .expect("first");
        // `ConcatFollowOnFragment`: собираем, только пока
        // `len + size < I2NP_MAX_MESSAGE_SIZE`.
        let mut total = MAX_FRAGMENT_DATA;
        let mut num = 1u8;
        while total < MAX_REASSEMBLED_MESSAGE_SIZE && num <= MAX_FRAGMENT_NUMBER {
            r.accept(
                &message(&follow_on(msg_id, num, false, &[0; MAX_FRAGMENT_DATA])),
                1_001,
            )
            .expect("follow-on");
            total += MAX_FRAGMENT_DATA;
            num += 1;
        }
        assert!(
            !r.has_partial(msg_id),
            "при достижении предела сообщение выброшено"
        );
        assert!(total >= MAX_REASSEMBLED_MESSAGE_SIZE);
    }

    #[test]
    fn partial_lives_eight_seconds() {
        let mut r = FragmentReassembler::new();
        let msg_id = 3;
        r.accept(&message(&first_fragment(msg_id, &[1])), 1_000)
            .expect("first");
        // `TunnelEndpoint::Cleanup`: `now > started + 8000`.
        assert_eq!(r.cleanup(1_000 + PARTIAL_MESSAGE_EXPIRATION_MS), 0);
        assert!(r.has_partial(msg_id));
        assert_eq!(r.cleanup(1_000 + PARTIAL_MESSAGE_EXPIRATION_MS + 1), 1);
        assert!(!r.has_partial(msg_id));
    }

    #[test]
    fn cleanup_uses_first_fragment_time() {
        let mut r = FragmentReassembler::new();
        let msg_id = 4;
        r.accept(&message(&first_fragment(msg_id, &[1])), 5_000)
            .expect("first");
        // Позднее продолжение не продлевает жизнь записи.
        r.accept(&message(&follow_on(msg_id, 1, false, &[2])), 9_000)
            .expect("follow-on");
        assert_eq!(r.cleanup(5_001 + PARTIAL_MESSAGE_EXPIRATION_MS), 1);
    }

    #[test]
    fn no_count_limit_on_partial_messages() {
        // i2pd не ограничивает число `m_IncompleteMessages` — только
        // время (см. notes/i2pd-bugs.md, запись 47). Зеркало не должно
        // выбрасывать новые сообщения при большом числе открытых.
        let mut r = FragmentReassembler::new();
        for msg_id in 0..256 {
            r.accept(&message(&first_fragment(msg_id, &[1])), 1_000)
                .expect("first");
        }
        assert_eq!(r.partial_len(), 256);
    }

    #[test]
    fn built_message_parses_back() {
        // Дымовой тест: сообщение, собранное `build_plain_tunnel_message`,
        // принимается сборщиком.
        let mut payload = vec![0x00, 0x00, 0x02];
        payload.extend_from_slice(b"hi");
        let m = build_plain_tunnel_message(&payload, &mut rand::rng()).expect("build");
        let mut r = FragmentReassembler::new();
        let blocks = r.accept(&m, 1_000).expect("accept");
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].message, b"hi");
    }

    #[test]
    fn reassembler_is_not_shared_between_tunnels() {
        // Один объект — один туннель: `msg_id` из другого туннеля не
        // должен досклеить чужое сообщение. Здесь просто проверяем, что
        // одинаковые `msg_id` в разных объектах независимы.
        let mut a = FragmentReassembler::new();
        let mut b = FragmentReassembler::new();
        a.accept(&message(&first_fragment(5, &[1])), 1_000)
            .expect("a");
        b.accept(&message(&follow_on(5, 1, true, &[2])), 1_001)
            .expect("b");
        assert_eq!(b.partial_len(), 0, "чужой follow-on не собирается");
        assert!(a.has_partial(5));
    }
}

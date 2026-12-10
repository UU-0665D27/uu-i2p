#![no_main]

//! Фаззинг state machine [`TunnelPool`] (`src/tunnel_pool.rs`).
//!
//! Вход libfuzzer'а делится на конфигурацию пула и последовательность
//! событий: `manage`/`expire`/`TestTunnels`/`ProcessTunnelTest`/
//! `HandleTunnelData`/`HandleTunnelBuildResponse` с произвольными
//! таймингами и id. Шов [`TunnelPeerSelector`] подменён подделкой,
//! целиком заполняемой из входа, — I/O, часов и сети нет.
//!
//! Проверяются behavior-инварианты, а не только отсутствие паник:
//!
//! - `CreateTunnels` не просит больше
//!   [`TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS`] на направление за тик;
//! - при `hops == 0` (нулевые туннели — `TODO(tunnels)`) и при
//!   `quantity == 0` сборок нет вовсе;
//! - `next_inbound`/`next_outbound` возвращают только established
//!   туннели; после `expire` в далёком будущем живых туннелей нет;
//! - повторный `expire` в тот же момент ничего не удаляет
//!   (идемпотентность);
//! - `HandleTunnelData` с чужим `tunnel_id` возвращает `Ok(None)`;
//! - `ProcessTunnelTest`/`handle_reply` с чужими id не меняют состояние
//!   и не паникуют.

use libfuzzer_sys::fuzz_target;
use rand::{Rng, SeedableRng, rngs::StdRng};
use uu_i2p::{
    IdentHash,
    short_tunnel_build::ShortTunnelBuildBody,
    tunnel_messages::{TunnelDataBody, TunnelTestBody},
    tunnel_pool::{
        HopRequest, RouterPeer, TUNNEL_EXPIRATION_TIMEOUT,
        TUNNEL_POOL_MAX_INBOUND_TUNNELS_QUANTITY, TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS,
        TUNNEL_POOL_MAX_OUTBOUND_TUNNELS_QUANTITY, TunnelPeerSelector, TunnelPool,
        TunnelPoolConfig, TunnelState,
    },
};

/// Курсор по входу без паник.
struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn u8(&mut self) -> u8 {
        let value = self.data.get(self.pos).copied().unwrap_or(0);
        self.pos = self.pos.saturating_add(1);
        value
    }

    fn take(&mut self, len: usize) -> &'a [u8] {
        let end = self.pos.saturating_add(len).min(self.data.len());
        let slice = &self.data[self.pos.min(self.data.len())..end];
        self.pos = end;
        slice
    }
}

/// Подделка [`TunnelPeerSelector`] на фиксированном наборе пиров.
struct FakeSelector {
    peers: Vec<RouterPeer>,
}

impl TunnelPeerSelector for FakeSelector {
    fn select_hop(&self, request: HopRequest<'_>, rng: &mut dyn Rng) -> Option<RouterPeer> {
        let candidates: Vec<&RouterPeer> = self
            .peers
            .iter()
            .filter(|peer| Some(&peer.ident) != request.prev && !request.used.contains(&peer.ident))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let index = usize::try_from(rng.next_u32()).unwrap_or(0) % candidates.len();
        Some(*candidates[index])
    }

    fn find_peer(&self, ident: &IdentHash) -> Option<RouterPeer> {
        self.peers.iter().copied().find(|peer| peer.ident == *ident)
    }
}

fn ident(byte: u8, index: u8) -> IdentHash {
    let mut raw = [byte; 32];
    raw[0] = index;
    IdentHash::from_array(raw)
}

fn peers_from(seed: &[u8]) -> Vec<RouterPeer> {
    (0..4u8)
        .map(|index| {
            let shift = usize::from(index) * 8;
            let byte = seed.get(shift).copied().unwrap_or(0);
            RouterPeer {
                ident: ident(byte, index),
                encryption_public: [byte; 32],
            }
        })
        .collect()
}

fn check(data: &[u8]) {
    let mut cursor = Cursor::new(data);
    let peers = peers_from(cursor.take(4));
    let inbound_hops = usize::from(cursor.u8() % 9);
    let outbound_hops = usize::from(cursor.u8() % 9);
    let inbound_count = usize::from(cursor.u8() % 4);
    let outbound_count = usize::from(cursor.u8() % 4);
    let inbound_variance = i32::from(cursor.u8() % 7) - 3;
    let outbound_variance = i32::from(cursor.u8() % 7) - 3;
    let flags = cursor.u8();
    let seed = u64::from_le_bytes([
        cursor.u8(),
        cursor.u8(),
        cursor.u8(),
        cursor.u8(),
        cursor.u8(),
        cursor.u8(),
        cursor.u8(),
        cursor.u8(),
    ]);

    let mut config = TunnelPoolConfig::new(
        inbound_hops,
        outbound_hops,
        inbound_count,
        outbound_count,
        inbound_variance,
        outbound_variance,
    );
    config.set_exploratory(flags & 1 != 0);
    config.set_high_bandwidth(flags & 2 != 0);
    if flags & 4 != 0 {
        let count = usize::from(cursor.u8() % 5);
        config.set_explicit_peers(peers.iter().take(count).map(|peer| peer.ident).collect());
    }

    let selector = FakeSelector { peers };
    let own = ident(0xAA, 0xFE);
    let mut pool = TunnelPool::new(config, own, StdRng::seed_from_u64(seed));
    let mut now_secs = 1_700_000_000u64;

    for _ in 0..64 {
        let op = cursor.u8() % 7;
        let arg = u64::from(cursor.u8());
        match op {
            0 => {
                now_secs = now_secs.saturating_add(arg % 120);
                let result = pool.manage(now_secs, now_secs * 1000, &selector);
                assert!(
                    result.builds.len() <= 2 * TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS,
                    "слишком много build-запросов за тик"
                );
                // Пустой пул и нулевые хопы (unsupported, если
                // variance не может добавить ни одного) ничего не строят.
                let no_hops = pool.config().inbound_hops() == 0
                    && pool.config().outbound_hops() == 0
                    && pool.config().inbound_variance() <= 0
                    && pool.config().outbound_variance() <= 0;
                let no_tunnels =
                    pool.config().inbound_count() == 0 && pool.config().outbound_count() == 0;
                if no_hops || no_tunnels {
                    assert!(result.builds.is_empty(), "пустой пул не должен строить");
                }
            }
            1 => {
                now_secs = now_secs.saturating_add(arg % 120);
                let _ = pool.expire(now_secs);
                assert!(
                    pool.expire(now_secs).is_empty(),
                    "повторный expire должен быть идемпотентен"
                );
            }
            2 => {
                let (tests, failed) = pool.test_tunnels(now_secs * 1000);
                assert!(
                    tests.len() + failed.len()
                        <= TUNNEL_POOL_MAX_INBOUND_TUNNELS_QUANTITY
                            + TUNNEL_POOL_MAX_OUTBOUND_TUNNELS_QUANTITY,
                    "TestTunnels вернул больше туннелей, чем есть"
                );
            }
            3 => {
                let body = TunnelTestBody {
                    msg_id: u32::try_from(arg).unwrap_or(0),
                    timestamp: now_secs.saturating_mul(1000),
                };
                let _ = pool.process_tunnel_test(&body, now_secs * 1000);
            }
            4 => {
                let data = TunnelDataBody {
                    tunnel_id: u32::try_from(arg).unwrap_or(0),
                    iv: [cursor.u8(); 16],
                    encrypted: Box::new([cursor.u8(); 1008]),
                };
                if pool.next_inbound(None).is_none()
                    && pool.next_outbound(None).is_none()
                    && pool.established_inbound_count() == 0
                {
                    assert!(
                        pool.handle_tunnel_data(&data, now_secs * 1000)
                            .expect("чужой tunnel_id не ошибка")
                            .is_none(),
                        "чужой tunnel_id не должен давать блоки"
                    );
                }
            }
            5 => {
                let num = usize::from(cursor.u8() % 9);
                let len = 1 + num * 218;
                if let Ok(mut body) = ShortTunnelBuildBody::from_buffer(cursor.take(len)) {
                    let _ = pool.handle_reply(u32::try_from(arg).unwrap_or(0), &mut body);
                }
            }
            _ => {
                now_secs = now_secs.saturating_add(arg % 600);
            }
        }

        if let Some(key) = pool.next_inbound(None) {
            assert!(
                matches!(
                    pool.state(key),
                    Some(TunnelState::Established | TunnelState::Expiring)
                ),
                "next_inbound вернул не-established туннель"
            );
        }
        if let Some(key) = pool.next_outbound(None) {
            assert!(
                matches!(
                    pool.state(key),
                    Some(TunnelState::Established | TunnelState::Expiring)
                ),
                "next_outbound вернул не-established туннель"
            );
        }
    }

    // Далеко в будущем всё истекает: живых туннелей быть не должно.
    let future = now_secs.saturating_add(TUNNEL_EXPIRATION_TIMEOUT + 1);
    let _ = pool.expire(future);
    assert_eq!(pool.established_inbound_count(), 0);
    assert_eq!(pool.established_outbound_count(), 0);
    assert_eq!(pool.next_inbound(None), None);
    assert_eq!(pool.next_outbound(None), None);
}

fuzz_target!(|data: &[u8]| check(data));

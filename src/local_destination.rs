//! Локальный destination: свой `LeaseSet2` и его публикация в netDb.
//!
//! Соответствует `LeaseSetDestination` из `libi2pd/Destination.cpp` —
//! ровно в той части, которая нужна роутеру с собственным пулом
//! входящих туннелей:
//!
//! - собрать `LeaseSet2` из своих установленных входящих туннелей
//!   (`UpdateLeaseSet` → `CreateNewLeaseSet`,
//!   `Destination.cpp:283-294`, `Destination.cpp:1633-1668`);
//! - опубликовать его через свой исходящий туннель ближайшему
//!   флудфиллу (`Publish`, `Destination.cpp:660-760`);
//! - дождаться `DeliveryStatus` с нашим `reply_token`
//!   (`HandleDeliveryStatusMessage`, `Destination.cpp:628-650`) и
//!   повторить публикацию, если подтверждение не пришло
//!   (`HandlePublishConfirmationTimer`, `Destination.cpp:763-780`).
//!
//! Модуль **не делает ввода-вывода**: он хранит состояние публикации
//! и собирает `DatabaseStore`. Заворачивание в роутерный garlic,
//! выбор флудфилла и туннелей — на стороне
//! [`RouterContext::manage_lease_sets`](crate::RouterContext::manage_lease_sets).
//! Так же разделены обязанности в i2pd: `LeaseSetDestination` зовёт
//! `WrapMessageForRouter` и `SendTunnelDataMsgTo`, а транспорт живёт
//! отдельно.
//!
//! ## Чего здесь нет
//!
//! - `LeaseSet` type 1 (`ElGamal`) — только стандартный `LeaseSet2`;
//! - `EncryptedLeaseSet2` (type 5) и `MetaLeaseSet2` (type 7);
//! - offline signing keys;
//! - периодическая проверка публикации (`RequestLeaseSet`,
//!   `PublishVerificationTimer`) — публикуем при изменении набора
//!   входящих туннелей и повторяем по таймауту подтверждения;
//! - приём `Data`/garlic для destination'а — это следующий шаг, здесь
//!   только публикация адреса.

use std::collections::HashSet;

use tracing::debug;

use crate::IdentHash;
use crate::database_store::{DatabaseStore, ReplyInstruction, StoreType};
use crate::error::{I2PError, Result};
use crate::ident_metrics::create_routing_key;
use crate::lease::{Lease, MAX_NUM_LEASES};
use crate::lease_set2::LeaseSet2;
use crate::private_keys::I2PPrivateKeys;
use crate::timestamp::date_string;
use crate::tunnel_pool::InboundLease;

/// Минимальный интервал между публикациями (`PUBLISH_MIN_INTERVAL`).
pub const LEASESET_PUBLISH_MIN_INTERVAL_MS: u64 = 20_000;

/// Ожидание подтверждения публикации (`PUBLISH_CONFIRMATION_TIMEOUT`).
pub const LEASESET_PUBLISH_CONFIRMATION_TIMEOUT_MS: u64 = 1_400;

/// Пауза перед повтором, если публиковать сейчас некуда
/// (`PUBLISH_RETRY_INTERVAL`).
pub const LEASESET_PUBLISH_RETRY_INTERVAL_MS: u64 = 11_200;

/// Оценка задержки на хоп, когда latency туннеля ещё неизвестна
/// (`HIGH_LATENCY_PER_HOP`, `Tunnel.h:49`).
pub const LEASESET_HIGH_LATENCY_PER_HOP_US: u64 = 250_000;

/// Сколько входящих туннелей класть в `LeaseSet`.
///
/// i2pd берёт `GetNumInboundTunnels() + 2` (два запасных), но не
/// больше [`MAX_NUM_LEASES`] (`Destination.cpp:283-285`).
#[must_use]
pub fn lease_set_lease_count(inbound_count: usize) -> usize {
    inbound_count
        .saturating_add(2)
        .min(usize::from(MAX_NUM_LEASES))
}

/// Локальный destination: ключи, текущий `LeaseSet2` и состояние
/// публикации.
pub struct LocalDestination {
    keys: I2PPrivateKeys,
    lease_set: Option<LeaseSet2>,
    /// `published timestamp` последнего собранного `LeaseSet2`
    /// (`m_LastPublishedTimestamp`): следующий обязан быть больше
    /// (`Destination.cpp:1628-1632`).
    last_published_timestamp: u32,
    /// `m_PublishReplyToken`: `0` — подтверждения не ждём.
    reply_token: u32,
    /// Когда ждать `DeliveryStatus` перестаёт иметь смысл.
    deadline_ms: Option<u64>,
    /// Время последней отправки (`m_LastSubmissionTime`).
    last_submission_ms: u64,
    /// Не раньше этого момента повторять публикацию
    /// (`SchedulePublishRetry`).
    retry_at_ms: Option<u64>,
    /// Флудфиллы, которым уже отправляли (`m_ExcludedFloodfills`).
    excluded: HashSet<IdentHash>,
    /// Нужно опубликовать `LeaseSet2` (новый или после таймаута).
    needs_publish: bool,
}

impl LocalDestination {
    /// Новый destination без `LeaseSet2`.
    #[must_use]
    pub fn new(keys: I2PPrivateKeys) -> Self {
        Self {
            keys,
            lease_set: None,
            last_published_timestamp: 0,
            reply_token: 0,
            deadline_ms: None,
            last_submission_ms: 0,
            retry_at_ms: None,
            excluded: HashSet::new(),
            needs_publish: false,
        }
    }

    /// Ключи destination'а.
    #[must_use]
    pub const fn keys(&self) -> &I2PPrivateKeys {
        &self.keys
    }

    /// `IdentHash` destination'а (`GetIdentHash`).
    #[must_use]
    pub const fn ident_hash(&self) -> &IdentHash {
        self.keys.public().ident_hash()
    }

    /// Текущий `LeaseSet2`.
    #[must_use]
    pub const fn lease_set(&self) -> Option<&LeaseSet2> {
        self.lease_set.as_ref()
    }

    /// Токен ожидающей публикации; `0` — не ждём.
    #[must_use]
    pub const fn reply_token(&self) -> u32 {
        self.reply_token
    }

    /// Ждём `DeliveryStatus` на публикацию?
    #[must_use]
    pub const fn is_publish_pending(&self) -> bool {
        self.reply_token != 0
    }

    /// Нужна ли публикация (новый `LeaseSet2` или провал).
    #[must_use]
    pub const fn needs_publish(&self) -> bool {
        self.needs_publish
    }

    /// Момент, до которого ждём подтверждение.
    #[must_use]
    pub const fn publish_deadline_ms(&self) -> Option<u64> {
        self.deadline_ms
    }

    /// Флудфиллы, которым уже отправляли.
    #[must_use]
    pub const fn excluded(&self) -> &HashSet<IdentHash> {
        &self.excluded
    }

    /// Добавляет флудфилл в исключённые (`m_ExcludedFloodfills`).
    pub fn exclude(&mut self, floodfill: IdentHash) {
        self.excluded.insert(floodfill);
    }

    /// Сбрасывает список исключённых (`m_ExcludedFloodfills.clear`).
    pub fn clear_excluded(&mut self) {
        self.excluded.clear();
    }

    /// Пересобирает `LeaseSet2`, если набор лиз изменился.
    ///
    /// `leases` — установленные входящие туннели (уже в нужном
    /// количестве, см. [`lease_set_lease_count`]).
    ///
    /// Возвращает `true`, если `LeaseSet2` обновился и его надо
    /// опубликовать. Пустой набор не публикуется: i2pd в этом случае
    /// отзывает `LeaseSet` (`SetLeaseSet(nullptr)`,
    /// `Destination.cpp:960-980`), а не рассылает пустой LS2.
    ///
    /// # Errors
    ///
    /// Ошибки сборки/подписи [`LeaseSet2::builder`].
    pub fn update_lease_set(&mut self, now_s: u64, leases: &[InboundLease]) -> Result<bool> {
        let desired: Vec<Lease> = leases
            .iter()
            .filter_map(|lease| lease.to_lease(now_s))
            .take(usize::from(MAX_NUM_LEASES))
            .collect();
        if desired.is_empty() {
            debug!("local destination: нет живых входящих туннелей для LeaseSet");
            return Ok(false);
        }
        if self
            .lease_set
            .as_ref()
            .is_some_and(|ls| ls.leases() == desired.as_slice())
        {
            return Ok(false);
        }

        // `published timestamp` обязан возрастать, иначе флудфилл
        // отбросит LS как не более новый (`Destination.cpp:1628-1632`).
        let published = now_s.max(u64::from(self.last_published_timestamp).saturating_add(1));
        let published = crate::numeric::narrow::<u32, _>(
            crate::numeric::tags::LOCAL_DESTINATION_PUBLISHED_TIMESTAMP,
            published,
        )?;
        let max_end_ms = desired
            .iter()
            .map(|lease| lease.end_date_ms)
            .max()
            .unwrap_or(0);
        // i2pd: `expires = (int)expirationTime - publishedTimestamp` и
        // `htobe16buf`, то есть знак и разрядность не проверяются.
        let expires = (max_end_ms / 1000).saturating_sub(u64::from(published));
        let expires = crate::numeric::narrow::<u16, _>(
            crate::numeric::tags::LOCAL_DESTINATION_EXPIRES,
            expires,
        )?;

        let lease_set = LeaseSet2::builder()
            .published_timestamp(published)
            .expires(expires)
            .leases(desired)
            .build(&self.keys)?;
        self.last_published_timestamp = published;
        self.lease_set = Some(lease_set);
        self.needs_publish = true;
        debug!(
            dest = %self.ident_hash().to_base64(),
            published,
            expires,
            leases = self.lease_set.as_ref().map_or(0, |ls| ls.leases().len()),
            "local destination: LeaseSet2 обновлён"
        );
        Ok(true)
    }

    /// Пора публиковать?
    ///
    /// i2pd `Publish` отказывается, пока ждёт предыдущий `reply_token`
    /// или не прошёл [`LEASESET_PUBLISH_MIN_INTERVAL_MS`]
    /// (`Destination.cpp:664-685`).
    #[must_use]
    pub fn due(&self, now_ms: u64) -> bool {
        self.needs_publish
            && self.reply_token == 0
            && self.lease_set.is_some()
            && now_ms
                >= self
                    .last_submission_ms
                    .saturating_add(LEASESET_PUBLISH_MIN_INTERVAL_MS)
            && self.retry_at_ms.is_none_or(|at| now_ms >= at)
    }

    /// Начинает публикацию: строит `DatabaseStore` с ответом на наш
    /// входящий туннель и запоминает токен/дедлайн.
    ///
    /// `reply_token` должен быть ненулевым: нулевой означает
    /// «`DeliveryStatus` не нужен», а публикация без подтверждения
    /// теряет смысл.
    ///
    /// # Errors
    ///
    /// - [`I2PError::Malformed`], если `LeaseSet2` ещё не собран или
    ///   `reply_token == 0`;
    /// - ошибки [`LeaseSet2::to_buffer`] и
    ///   [`DatabaseStore::new_lease_set_typed_with_reply`].
    pub fn begin_publish(
        &mut self,
        now_ms: u64,
        reply_token: u32,
        reply: ReplyInstruction,
        timeout_ms: u64,
    ) -> Result<DatabaseStore> {
        if reply_token == 0 {
            return Err(I2PError::Malformed(
                "local destination: reply_token must be non-zero",
            ));
        }
        let lease_set = self
            .lease_set
            .as_ref()
            .ok_or(I2PError::Malformed("local destination: no LeaseSet2"))?;
        let bytes = lease_set.to_buffer()?;
        let store = DatabaseStore::new_lease_set_typed_with_reply(
            *lease_set.ident_hash(),
            StoreType::LeaseSet2,
            bytes,
            reply_token,
            Some(reply),
        )?;
        self.reply_token = reply_token;
        self.deadline_ms = Some(now_ms.saturating_add(timeout_ms));
        self.retry_at_ms = None;
        Ok(store)
    }

    /// Публикация действительно ушла в туннель: запоминаем время
    /// (`m_LastSubmissionTime`) и снимаем флаг «нужно публиковать».
    pub const fn note_sent(&mut self, now_ms: u64) {
        self.last_submission_ms = now_ms;
        self.needs_publish = false;
    }

    /// Отменяет начатую публикацию, которая не ушла (ошибка
    /// оборачивания). Токен не должен висеть до таймаута.
    pub const fn abort_publish(&mut self) {
        self.reply_token = 0;
        self.deadline_ms = None;
        self.needs_publish = true;
    }

    /// Подтверждает публикацию по `msg_id` из `DeliveryStatus`.
    ///
    /// Возвращает `true`, если это был наш токен. Список исключённых
    /// флудфиллов сбрасывается, как в `HandleDeliveryStatusMessage`
    /// (`Destination.cpp:628-650`).
    pub fn confirm_publish(&mut self, msg_id: u32) -> bool {
        if self.reply_token == 0 || msg_id != self.reply_token {
            return false;
        }
        debug!(
            dest = %self.ident_hash().to_base64(),
            token = msg_id,
            "local destination: публикация LeaseSet подтверждена"
        );
        self.reply_token = 0;
        self.deadline_ms = None;
        self.retry_at_ms = None;
        self.excluded.clear();
        self.needs_publish = false;
        true
    }

    /// Проверяет дедлайн ожидания подтверждения.
    ///
    /// `Some(token)` — подтверждение не пришло, публикацию надо
    /// повторить (`HandlePublishConfirmationTimer`,
    /// `Destination.cpp:763-780`).
    pub fn handle_timeout(&mut self, now_ms: u64) -> Option<u32> {
        let deadline = self.deadline_ms?;
        if self.reply_token == 0 || now_ms < deadline {
            return None;
        }
        let token = std::mem::take(&mut self.reply_token);
        self.deadline_ms = None;
        self.needs_publish = true;
        Some(token)
    }

    /// Откладывает повтор: публиковать пока некуда (нет флудфилла или
    /// подходящих туннелей) — `SchedulePublishRetry`
    /// (`Destination.cpp:748-762`). Список исключённых тоже
    /// сбрасывается: следующий заход начнётся с ближайшего.
    pub fn schedule_retry(&mut self, now_ms: u64) {
        self.reply_token = 0;
        self.deadline_ms = None;
        self.needs_publish = true;
        self.excluded.clear();
        self.retry_at_ms = Some(now_ms.saturating_add(LEASESET_PUBLISH_RETRY_INTERVAL_MS));
    }

    /// Сколько ждать `DeliveryStatus` (`Publish`, `Destination.cpp:735-745`).
    ///
    /// `1400 мс` плюс средняя задержка туннелей, а если она ещё
    /// неизвестна — `250 мс` на хоп.
    #[must_use]
    pub fn publish_timeout_ms(
        inbound_latency_us: Option<u32>,
        inbound_hops: u64,
        outbound_latency_us: Option<u32>,
        outbound_hops: u64,
    ) -> u64 {
        LEASESET_PUBLISH_CONFIRMATION_TIMEOUT_MS
            .saturating_add(latency_ms(inbound_latency_us, inbound_hops))
            .saturating_add(latency_ms(outbound_latency_us, outbound_hops))
    }
}

/// Задержка туннеля в миллисекундах для таймаута публикации.
fn latency_ms(latency_us: Option<u32>, hops: u64) -> u64 {
    latency_us.map_or_else(
        || hops.saturating_mul(LEASESET_HIGH_LATENCY_PER_HOP_US) / 1000,
        |us| u64::from(us) / 1000,
    )
}

/// Ключ маршрутизации `LeaseSet` на текущие сутки
/// (`NetDb::GetClosestFloodfill` → `CreateRoutingKey(destination)`).
#[must_use]
pub fn lease_set_routing_key(dest: &IdentHash, now_s: u64) -> IdentHash {
    create_routing_key(dest, &date_string(now_s))
}

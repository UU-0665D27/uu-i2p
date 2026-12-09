//! Состояние клиентских запросов `LeaseSet2` (i2pd `LeaseSetRequest`).
//!
//! Соответствует `LeaseSetDestination::m_LeaseSetRequests` и
//! `LeaseSetRequest` из `Destination.h:118-140`, `Destination.cpp:786-1030`.
//! Модуль синхронный и без I/O: время передаётся параметром, отправку и
//! выбор туннелей/флудфиллов делает [`crate::router_context::RouterContext`].
//!
//! # Что повторяет i2pd
//!
//! - [`LEASESET_REQUEST_TIMEOUT_MS`] — 1200 мс между попытками
//!   (`LEASESET_REQUEST_TIMEOUT`, `Destination.h:52`);
//! - [`MAX_LEASESET_REQUEST_TIMEOUT_MS`] — 17 с на весь запрос
//!   (`MAX_LEASESET_REQUEST_TIMEOUT`, `Destination.h:53`);
//! - [`MAX_NUM_FLOODFILLS_PER_REQUEST`] — не больше 7 флудфиллов
//!   (`Destination.h:56`, `Destination.cpp:617`);
//! - повторный `RequestLeaseSet` к тому же destination'у:
//!   внутри таймаута — дубликат (в i2pd добавляется ещё один callback),
//!   после — запрос считается сломанным и удаляется
//!   (`Destination.cpp:898-906`);
//! - провал запроса, когда флудфиллы кончились или вышло время
//!   (`SendNextLeaseSetRequest`, `Destination.cpp:629-634`).
//!
//! # Чего нет
//!
//! - колбэков `requestComplete`: у нас запрос завершается
//!   [`LeaseSetRequests::complete`], а результат забирает вызывающий слой;
//! - `requestedBlindedKey` (зашифрованные `LeaseSet2`, тип 5) — отдельная
//!   итерация.

use std::collections::{HashMap, HashSet};

use crate::IdentHash;

/// Интервал между попытками (`LEASESET_REQUEST_TIMEOUT`, `Destination.h:52`).
pub const LEASESET_REQUEST_TIMEOUT_MS: u64 = 1_200;

/// Максимальное время жизни запроса
/// (`MAX_LEASESET_REQUEST_TIMEOUT`, `Destination.h:53`).
pub const MAX_LEASESET_REQUEST_TIMEOUT_MS: u64 = 17_000;

/// Сколько флудфиллов можно опросить в одном запросе
/// (`MAX_NUM_FLOODFILLS_PER_REQUEST`, `Destination.h:56`).
pub const MAX_NUM_FLOODFILLS_PER_REQUEST: usize = 7;

/// Что делать с запросом при [`LeaseSetRequests::request`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestOutcome {
    /// Запроса не было — зарегистрировали новый.
    Added,
    /// Запрос уже идёт и ещё не истёк.
    Duplicate,
    /// Запрос висел дольше [`MAX_LEASESET_REQUEST_TIMEOUT_MS`] — удалён
    /// как сломанный (`Destination.cpp:900-905`).
    ExpiredDuplicate,
    /// Запрос не начат: destination не готов (нет пула туннелей или
    /// своего destination'а). i2pd `RequestDestination` в этом случае
    /// возвращает `false` и сразу зовёт callback с `nullptr`
    /// (`Destination.cpp:815-822`).
    NotReady,
    /// Запрос не начат: в netDb нет ни одного подходящего флудфилла
    /// (`Destination.cpp:911-916`, «Can't request `LeaseSet`, no
    /// floodfills found»).
    NoFloodfills,
}

/// Следующий шаг по запросу.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NextStep {
    /// Пора послать `DatabaseLookup` следующему флудфиллу.
    Send,
    /// Ждём [`LEASESET_REQUEST_TIMEOUT_MS`] с прошлой попытки.
    Wait,
    /// Запрос провален: время вышло, флудфиллы кончились или запроса
    /// нет. Вызывающий обязан удалить его.
    Failed,
}

/// Один клиентский запрос `LeaseSet2`.
#[derive(Debug, Clone)]
pub struct LeaseSetRequest {
    /// Флудфиллы, у которых уже спрашивали (и кого прислали в
    /// `DatabaseSearchReply`).
    pub excluded: HashSet<IdentHash>,
    /// Когда запрос создан.
    pub request_time_ms: u64,
    /// Когда последний раз отправляли; `0` — ещё не отправляли.
    pub last_send_ms: u64,
    /// Сколько раз отправляли.
    pub attempts: u32,
    /// `DatabaseSearchReply` требует отправки немедленно, даже если
    /// общий предел [`MAX_LEASESET_REQUEST_TIMEOUT_MS`] уже вышел.
    ///
    /// i2pd `HandleDatabaseSearchReplyMessage` зовёт
    /// `SendNextLeaseSetRequest` напрямую (`Destination.cpp:607`), а
    /// тот проверяет только [`MAX_NUM_FLOODFILLS_PER_REQUEST`]
    /// (`Destination.cpp:613-634`); проверку общего предела делает
    /// только таймер (`Destination.cpp:983`).
    pub resend_now: bool,
}

impl LeaseSetRequest {
    fn new(now_ms: u64) -> Self {
        Self {
            excluded: HashSet::new(),
            request_time_ms: now_ms,
            last_send_ms: 0,
            attempts: 0,
            resend_now: false,
        }
    }
}

/// Пул запросов `LeaseSet2` по хешу destination'а.
#[derive(Debug, Default)]
pub struct LeaseSetRequests {
    requests: HashMap<IdentHash, LeaseSetRequest>,
}

impl LeaseSetRequests {
    /// Пустой пул.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Начать запрос `dest`.
    ///
    /// Повторяет `LeaseSetDestination::RequestLeaseSet`
    /// (`Destination.cpp:886-910`): уже идущий запрос не перезапускается,
    /// а зависший дольше [`MAX_LEASESET_REQUEST_TIMEOUT_MS`] удаляется.
    pub fn request(&mut self, dest: IdentHash, now_ms: u64) -> RequestOutcome {
        if let Some(existing) = self.requests.get(&dest) {
            if now_ms
                > existing
                    .request_time_ms
                    .saturating_add(MAX_LEASESET_REQUEST_TIMEOUT_MS)
            {
                self.requests.remove(&dest);
                return RequestOutcome::ExpiredDuplicate;
            }
            return RequestOutcome::Duplicate;
        }
        self.requests.insert(dest, LeaseSetRequest::new(now_ms));
        RequestOutcome::Added
    }

    /// Запрос идёт?
    #[must_use]
    pub fn is_pending(&self, dest: &IdentHash) -> bool {
        self.requests.contains_key(dest)
    }

    /// Состояние запроса.
    #[must_use]
    pub fn get(&self, dest: &IdentHash) -> Option<&LeaseSetRequest> {
        self.requests.get(dest)
    }

    /// Хеши всех активных запросов.
    pub fn destinations(&self) -> impl Iterator<Item = IdentHash> + '_ {
        self.requests.keys().copied()
    }

    /// Завершить запрос (успех или провал). `true`, если он был.
    pub fn complete(&mut self, dest: &IdentHash) -> bool {
        self.requests.remove(dest).is_some()
    }

    /// Удалить запрос и вернуть его состояние.
    pub fn remove(&mut self, dest: &IdentHash) -> Option<LeaseSetRequest> {
        self.requests.remove(dest)
    }

    /// Сколько запросов идёт.
    #[must_use]
    pub fn len(&self) -> usize {
        self.requests.len()
    }

    /// Запросов нет.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }

    /// Следующий шаг по запросу.
    ///
    /// Это путь **таймера** (`HandleRequestTimeoutTimer`,
    /// `Destination.cpp:975-1005`): проверяется только общий предел
    /// [`MAX_LEASESET_REQUEST_TIMEOUT_MS`] и интервал между попытками.
    /// Лимита в [`MAX_NUM_FLOODFILLS_PER_REQUEST`] здесь **нет** — i2pd
    /// проверяет его только в `SendNextLeaseSetRequest`, то есть по
    /// `DatabaseSearchReply` (см. [`Self::note_search_reply`]).
    ///
    /// Запрос, помеченный [`Self::note_search_reply`], шлётся сразу:
    /// i2pd на этом пути общий предел не проверяет.
    #[must_use]
    pub fn next_step(&self, dest: &IdentHash, now_ms: u64) -> NextStep {
        let Some(request) = self.requests.get(dest) else {
            return NextStep::Failed;
        };
        if request.resend_now {
            return NextStep::Send;
        }
        if now_ms
            >= request
                .request_time_ms
                .saturating_add(MAX_LEASESET_REQUEST_TIMEOUT_MS)
        {
            return NextStep::Failed;
        }
        if request.last_send_ms != 0
            && now_ms
                < request
                    .last_send_ms
                    .saturating_add(LEASESET_REQUEST_TIMEOUT_MS)
        {
            return NextStep::Wait;
        }
        NextStep::Send
    }

    /// Отметить отправку флудфиллу `floodfill`.
    ///
    /// Возвращает `false`, если запрос уже завершён.
    pub fn mark_sent(&mut self, dest: &IdentHash, floodfill: IdentHash, now_ms: u64) -> bool {
        let Some(request) = self.requests.get_mut(dest) else {
            return false;
        };
        request.excluded.insert(floodfill);
        request.last_send_ms = now_ms;
        request.attempts = request.attempts.saturating_add(1);
        request.resend_now = false;
        true
    }

    /// Реакция на `DatabaseSearchReply` по этому запросу.
    ///
    /// i2pd `HandleDatabaseSearchReplyMessage` сразу зовёт
    /// `SendNextLeaseSetRequest` (`Destination.cpp:590-634`), не дожидаясь
    /// [`LEASESET_REQUEST_TIMEOUT_MS`]. В отличие от пути таймера, здесь
    /// проверяется лимит [`MAX_NUM_FLOODFILLS_PER_REQUEST`].
    ///
    /// `false` — флудфиллы кончились: вызывающий обязан завершить
    /// запрос как проваленный (`request->Complete (nullptr)`).
    pub fn note_search_reply(&mut self, dest: &IdentHash) -> bool {
        let Some(request) = self.requests.get_mut(dest) else {
            return false;
        };
        if request.excluded.len() >= MAX_NUM_FLOODFILLS_PER_REQUEST {
            return false;
        }
        request.last_send_ms = 0;
        request.resend_now = true;
        true
    }
}

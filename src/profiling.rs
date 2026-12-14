//! `RouterProfile` — история поведения роутера в сети.
//!
//! i2pd ведёт профиль для каждого встреченного роутера и использует
//! его при выборе первых/последних хопов туннеля: если роутер часто
//! отказывает, не отвечает на build-запросы или помечался unreachable,
//! его не выбирают.
//!
//! Соответствует `RouterProfile` из `Profiling.cpp` / `Profiling.h`:
//! структура полей, инкременты, пороги, `IsBad` и файловая
//! персистентность (`Save`/`Load` в INI, каталог `peerProfiles/` из
//! [`ProfileStore`]).
//!
//! ## Где живут профили
//!
//! i2pd держит профиль внутри `RouterInfo` (`m_Profile`) и в глобальной
//! мапе `g_Profiles` с отложенными обновлениями (`UpdateRouterProfile`).
//! У нас RI неизменяем, поэтому профили лежат в
//! [`crate::netdb::NetDb`] за `Mutex`:
//!
//! - [`crate::netdb::NetDb::update_profile`] — создаёт профиль
//!   (`GetRouterProfile`) и применяет обновление немедленно; события
//!   копит [`crate::tunnel_pool::TunnelPool`] (`PeerProfileEvent`),
//!   применяет [`crate::router_context::RouterContext`];
//! - [`crate::netdb::NetDb::delete_obsolete_profiles`] —
//!   `DeleteObsoleteProfiles`, вызывается из тика роутера.
//!
//! Запись на диск — [`ProfileStore`] и [`crate::NetDb`]:
//! `PersistProfiles`/`SaveProfiles`/`DeleteFilesFromDisk`
//! (`Profiling.cpp:343-422`). Профиль загружается лениво при первом
//! обращении (`GetRouterProfile` → `RouterProfile::Load`).
//!
//! ## Что НЕ портировано
//!
//! - `UpdateRouterProfile` (postponed updates) — глобальный стейт;
//!   у нас обновление применяется сразу, а не через очередь на тике.

use rand::Rng;
use std::{
    fs, io,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::UNIX_EPOCH,
};

use crate::{IdentHash, error::I2PError};

// --- константы -----------------------------------------------------------

/// Через сколько секунд профиль считается устаревшим и может быть
/// удалён (в i2pd — `PEER_PROFILE_EXPIRATION_TIMEOUT`).
pub const PEER_PROFILE_EXPIRATION_TIMEOUT: u64 = 36 * 60 * 60; // 1.5 суток

/// Через сколько секунд после последнего отказа роутер перестаёт
/// считаться «недавно отказавшим».
pub const PEER_PROFILE_DECLINED_RECENTLY_INTERVAL: u64 = 330;

/// Через сколько секунд после пометки unreachable она сбрасывается
/// (если роутер не помечен снова).
pub const PEER_PROFILE_UNREACHABLE_INTERVAL: u64 = 480;

/// Сколько неотвеченных build-запросов нужно, чтобы профиль
/// считался «полезным» (для сохранения на диск и повторного
/// использования).
pub const PEER_PROFILE_USEFUL_THRESHOLD: f32 = 3.0;

/// Порог declined (без agreed), после которого роутер считается
/// «всегда отказывающим».
pub const PEER_PROFILE_ALWAYS_DECLINING_NUM: u32 = 5;

// --- RouterProfile -------------------------------------------------------

/// Накопительная статистика по одному роутеру.
///
/// ## Обновляемость
///
/// Все мутирующие методы обновляют [`last_update_time`] и ставят
/// флаг [`is_updated`]. Это позволяет слою персистентности сохранять
/// только изменённые профили. Геттеры времени (`last_update_time`,
/// `last_access_time`, `last_persist_time`) не мутируют.
///
/// ## Замечание про `now_s`
///
/// Каждый метод, которому нужно текущее время, принимает его
/// параметром. Это (а) делает тесты детерминированными, (б) не
/// тащит сюда `SystemTime` и не создаёт соблазн читать часы из
/// середины логики.
///
/// [`last_update_time`]: Self::last_update_time
/// [`is_updated`]: Self::is_updated
#[derive(Debug, Clone)]
pub struct RouterProfile {
    // --- timestamps (seconds since epoch) ---
    last_decline_time: u64,
    last_unreachable_time: u64,
    last_update_time: u64,
    last_access_time: u64,
    last_persist_time: u64,
    // --- participation ---
    num_tunnels_agreed: u32,
    num_tunnels_declined: u32,
    /// Дробное: половина туннеля, в котором мы — не первый хоп,
    /// приносит +0.5. Округление до `u32` теряло бы это.
    num_tunnels_non_replied: f32,
    // --- usage ---
    num_times_taken: u32,
    num_times_rejected: u32,
    has_connected: bool,
    is_duplicated: bool,
    /// Последний SSU2-endpoint пира для неопубликованного адреса
    /// (`RouterProfile::m_LastEndpoint`).
    last_endpoint: Option<SocketAddr>,
    // --- dirty ---
    is_updated: bool,
}

impl RouterProfile {
    /// Новый профиль. Все счётчики — нули, `last_update_time = now_s`.
    #[must_use]
    pub const fn new(now_s: u64) -> Self {
        Self {
            last_decline_time: 0,
            last_unreachable_time: 0,
            last_update_time: now_s,
            last_access_time: 0,
            last_persist_time: 0,
            num_tunnels_agreed: 0,
            num_tunnels_declined: 0,
            num_tunnels_non_replied: 0.0,
            num_times_taken: 0,
            num_times_rejected: 0,
            has_connected: false,
            is_duplicated: false,
            last_endpoint: None,
            is_updated: false,
        }
    }

    // --- timestamps ------------------------------------------------------

    #[must_use]
    pub const fn last_update_time(&self) -> u64 {
        self.last_update_time
    }

    #[must_use]
    pub const fn last_access_time(&self) -> u64 {
        self.last_access_time
    }

    pub const fn set_last_access_time(&mut self, ts: u64) {
        self.last_access_time = ts;
    }

    #[must_use]
    pub const fn last_persist_time(&self) -> u64 {
        self.last_persist_time
    }

    pub const fn set_last_persist_time(&mut self, ts: u64) {
        self.last_persist_time = ts;
    }

    #[must_use]
    pub const fn is_updated(&self) -> bool {
        self.is_updated
    }

    pub const fn set_updated(&mut self, updated: bool) {
        self.is_updated = updated;
    }

    // --- participation ---------------------------------------------------

    /// Ответ роутера на build-request туннеля.
    ///
    /// Соответствует `RouterProfile::TunnelBuildResponse`:
    /// `ret > 0` — отказ (declined), `ret == 0` — согласие (agreed).
    /// При согласии `last_decline_time` сбрасывается в ноль: i2pd
    /// считает, что «недавно отказавший» статус снимается первым же
    /// согласием.
    pub const fn tunnel_build_response(&mut self, ret: u8, now_s: u64) {
        self.update_time(now_s);
        if ret > 0 {
            self.num_tunnels_declined += 1;
            self.last_decline_time = now_s;
        } else {
            self.num_tunnels_agreed += 1;
            self.last_decline_time = 0;
        }
    }

    /// Роутер не ответил на build-request.
    ///
    /// `tunnel_length` — число хопов в туннеле. Вклад роутера в
    /// `non_replied` равен `1 / tunnel_length`: чем длиннее туннель,
    /// тем меньше вероятность, что «молчание» — именно на этом хопе.
    ///
    /// Соответствует `RouterProfile::TunnelNonReplied`.
    ///
    /// `tunnel_length` — `usize`, как число хопов в
    /// [`crate::tunnel_config::TunnelConfig`], чтобы не делать
    /// молчаливых сужений на вызывающей стороне.
    pub fn tunnel_non_replied(&mut self, tunnel_length: usize, now_s: u64) {
        if tunnel_length == 0 {
            return;
        }
        if tunnel_length == 1 {
            self.num_tunnels_non_replied += 1.0;
        } else {
            // i2pd: `1.0f/tunnelLength` — float-деление, приводим явно.
            #[allow(clippy::cast_precision_loss)]
            let fl = tunnel_length as f32;
            self.num_tunnels_non_replied += 1.0 / fl;
        }
        self.update_time(now_s);
        // i2pd: если non_replied больше половины от «ответивших» и
        // больше 3 — пометить как недавно отказавшего.
        let responded = u64::from(self.num_tunnels_agreed) + u64::from(self.num_tunnels_declined);
        #[allow(clippy::cast_precision_loss)]
        let responded_f = responded as f32;
        if self.num_tunnels_non_replied > responded_f && self.num_tunnels_non_replied > 3.0 {
            self.last_decline_time = now_s;
        }
    }

    // --- reachability ----------------------------------------------------

    /// Помечает роутер как unreachable (или снимает пометку).
    ///
    /// Соответствует `RouterProfile::Unreachable`.
    pub const fn set_unreachable(&mut self, unreachable: bool, now_s: u64) {
        self.last_unreachable_time = if unreachable { now_s } else { 0 };
        self.update_time(now_s);
    }

    /// Успешное соединение с роутером (любое: входящее или NTCP2).
    ///
    /// Соответствует `RouterProfile::Connected`.
    pub const fn connected(&mut self, now_s: u64) {
        self.has_connected = true;
        self.update_time(now_s);
    }

    /// Помечает роутер как duplicated (найден другой с тем же ключом,
    /// или адрес в `SessionConfirmed` не совпал с опубликованным).
    ///
    /// Соответствует `RouterProfile::Duplicated`. В отличие от
    /// остальных мутаторов, `UpdateTime` здесь i2pd **не делает** —
    /// `Duplicated` вызывается из `UpdateRouterProfile`-колбэка,
    /// время не важно.
    pub const fn set_duplicated(&mut self) {
        self.is_duplicated = true;
    }

    /// Запоминает SSU2-endpoint пира с неопубликованным адресом
    /// (`RouterProfile::SetLastEndpoint`, `Profiling.h:90`).
    ///
    /// `UpdateTime` i2pd здесь не вызывает: сеттер только присваивает
    /// endpoint.
    pub const fn set_last_endpoint(&mut self, endpoint: SocketAddr) {
        self.last_endpoint = Some(endpoint);
    }

    /// Последний SSU2-endpoint пира (`RouterProfile::GetLastEndpoint`).
    #[must_use]
    pub const fn last_endpoint(&self) -> Option<SocketAddr> {
        self.last_endpoint
    }

    /// Годен ли запомненный endpoint как адрес нужного семейства
    /// (`RouterProfile::HasLastEndpoint`, `Profiling.h:91-92`):
    /// адрес не unspecified, порт не нулевой, семейство совпадает.
    #[must_use]
    pub fn has_last_endpoint(&self, v4: bool) -> bool {
        self.last_endpoint.is_some_and(|endpoint| {
            !endpoint.ip().is_unspecified() && endpoint.port() != 0 && (v4 == endpoint.is_ipv4())
        })
    }

    /// Роутер помечался unreachable и пометка ещё не истекла?
    ///
    /// Побочно сбрасывает `last_unreachable_time` в ноль, если он
    /// устарел (i2pd делает так же — см. `RouterProfile::IsUnreachable`).
    /// Поэтому `&mut self`.
    pub const fn is_unreachable(&mut self, now_s: u64) -> bool {
        if self.last_unreachable_time == 0 {
            return false;
        }
        // i2pd проверяет оба направления, чтобы пережить скачок часов.
        if now_s > self.last_unreachable_time + PEER_PROFILE_UNREACHABLE_INTERVAL
            || now_s + PEER_PROFILE_UNREACHABLE_INTERVAL < self.last_unreachable_time
        {
            self.last_unreachable_time = 0;
        }
        self.last_unreachable_time != 0
    }

    /// Роутер недавно отказал (или «молчал» слишком много раз)?
    ///
    /// Побочно сбрасывает `last_decline_time`, если он устарел.
    pub const fn is_declined_recently(&mut self, now_s: u64) -> bool {
        if self.last_decline_time == 0 {
            return false;
        }
        if now_s > self.last_decline_time + PEER_PROFILE_DECLINED_RECENTLY_INTERVAL
            || now_s + PEER_PROFILE_DECLINED_RECENTLY_INTERVAL < self.last_decline_time
        {
            self.last_decline_time = 0;
        }
        self.last_decline_time != 0
    }

    // --- accessors для persistence / diagnostics -------------------------

    #[must_use]
    pub const fn is_duplicated(&self) -> bool {
        self.is_duplicated
    }

    /// Сколько build-запросов роутер принял (`m_NumTunnelsAgreed`).
    #[must_use]
    pub const fn num_tunnels_agreed(&self) -> u32 {
        self.num_tunnels_agreed
    }

    /// Сколько build-запросов роутер отклонил (`m_NumTunnelsDeclined`).
    #[must_use]
    pub const fn num_tunnels_declined(&self) -> u32 {
        self.num_tunnels_declined
    }

    /// Накопленные «молчания» (`m_NumTunnelsNonReplied`).
    #[must_use]
    pub const fn num_tunnels_non_replied(&self) -> f32 {
        self.num_tunnels_non_replied
    }

    /// Сколько раз роутера брали в путь (`m_NumTimesTaken`).
    #[must_use]
    pub const fn num_times_taken(&self) -> u32 {
        self.num_times_taken
    }

    /// Сколько раз роутера отбросили как плохого
    /// (`m_NumTimesRejected`).
    #[must_use]
    pub const fn num_times_rejected(&self) -> u32 {
        self.num_times_rejected
    }

    /// Было ли успешное соединение (`m_HasConnected`).
    #[must_use]
    pub const fn has_connected(&self) -> bool {
        self.has_connected
    }

    /// Время последней пометки unreachable (`m_LastUnreachableTime`).
    #[must_use]
    pub const fn last_unreachable_time(&self) -> u64 {
        self.last_unreachable_time
    }

    /// Ставит `last_update_time` из файла профиля
    /// (`RouterProfile::Load`).
    pub const fn set_last_update_time(&mut self, ts: u64) {
        self.last_update_time = ts;
    }

    /// Применяет поля, прочитанные из INI-профиля
    /// (`RouterProfile::Load`, `Profiling.cpp:115-170`).
    const fn apply_persisted(&mut self, ini: &ProfileIni) {
        self.last_unreachable_time = ini.last_unreachable_time;
        self.num_tunnels_agreed = ini.agreed;
        self.num_tunnels_declined = ini.declined;
        self.num_tunnels_non_replied = ini.non_replied;
        self.num_times_taken = ini.taken;
        self.num_times_rejected = ini.rejected;
        self.has_connected = ini.connected;
        self.is_duplicated = ini.duplicated;
        self.is_updated = false;
    }

    /// У роутера есть хоть какая-то осмысленная история?
    ///
    /// Соответствует `RouterProfile::IsReal`: успешное соединение,
    /// либо хотя бы один agreed/declined build-response.
    #[must_use]
    pub const fn is_real(&self) -> bool {
        self.has_connected || self.num_tunnels_agreed > 0 || self.num_tunnels_declined > 0
    }

    /// Профиль стоит сохранять на диск?
    ///
    /// Соответствует `RouterProfile::IsUseful`.
    #[must_use]
    pub fn is_useful(&self) -> bool {
        self.is_real() || self.num_tunnels_non_replied >= PEER_PROFILE_USEFUL_THRESHOLD
    }

    /// Доля согласий меньше 20%?
    ///
    /// Соответствует `RouterProfile::IsLowPartcipationRate`
    /// (`4*agreed < declined`).
    #[must_use]
    pub const fn is_low_participation_rate(&self) -> bool {
        4 * self.num_tunnels_agreed < self.num_tunnels_declined
    }

    /// Слишком много молчаний относительно ответов?
    ///
    /// Соответствует `RouterProfile::IsLowReplyRate`.
    #[must_use]
    pub fn is_low_reply_rate(&self) -> bool {
        let total = u64::from(self.num_tunnels_agreed) + u64::from(self.num_tunnels_declined);
        #[allow(clippy::cast_precision_loss)]
        let threshold = 10.0 * ((total + 1) as f32);
        self.num_tunnels_non_replied > threshold
    }

    /// Ни одного согласия, но много отказов?
    ///
    /// Соответствует `RouterProfile::IsAlwaysDeclining`.
    #[must_use]
    pub const fn is_always_declining(&self) -> bool {
        self.num_tunnels_agreed == 0
            && self.num_tunnels_declined >= PEER_PROFILE_ALWAYS_DECLINING_NUM
    }

    // --- selection -------------------------------------------------------

    /// Стоит ли пропустить этого роутера при выборе пиров?
    ///
    /// ... (док про параметры как был) ...
    ///
    /// ## Порядок проверок
    ///
    /// Ровно как в i2pd:
    ///
    /// 1. `is_unreachable` / `is_duplicated` / `is_declined_recently`
    ///    — без rng.
    /// 2. Один `roll = rng.next_u32() % 100` — вычисление
    ///    `check_is_known`. Если `check_is_known` и у роутера нет
    ///    ни одного agreed/declined — сразу `return true`.
    /// 3. Второй бросок — либо `rng.next_u32() % total`, либо,
    ///    если история пустая, но есть `non_replied` — сравнение
    ///    через `%` от `floor(non_replied)`.
    ///
    /// ## Отличие от i2pd
    ///
    /// В i2pd шаг 3 делает C-cast `(int)m_NumTunnelsNonReplied`.
    /// При `non_replied < 1.0` это даёт ноль, и следующая операция
    /// `rng() % 0` — UB. При очень больших значениях — тоже UB.
    /// Мы работаем в `f64` без приведения к целому (значения
    /// представимы точно, а `%` на f64 даёт тот же результат, что
    /// целочисленный `%`), а на входе явно проверяем инвариант
    /// «неотрицательно и конечно».
    ///
    /// # Panics
    ///
    /// Паникует, если `num_tunnels_non_replied` оказался NaN,
    /// `±∞` или отрицательным. По построению ([`Self::tunnel_non_replied`]
    /// прибавляет только `1.0` или `1.0/n` при `n >= 1`) это
    /// невозможно; нарушение инварианта сигналит о баге в самом
    /// `RouterProfile`, а не о проблеме входных данных.
    pub fn is_bad(
        &mut self,
        now_s: u64,
        tunnel_creation_success_rate: f64,
        rng: &mut dyn Rng,
    ) -> bool {
        if self.is_unreachable(now_s) || self.is_duplicated {
            return true;
        }
        if self.is_declined_recently(now_s) {
            return true;
        }

        // Инвариант по построению. Проверяем явно: дальше это
        // значение участвует в арифметике, и тихо пропущенный
        // NaN привёл бы к «случайно неверному» решению при выборе
        // пиров, которое очень трудно отловить.
        assert!(
            self.num_tunnels_non_replied.is_finite() && self.num_tunnels_non_replied >= 0.0,
            "RouterProfile invariant violated: \
             num_tunnels_non_replied must be finite and non-negative, got {}",
            self.num_tunnels_non_replied,
        );

        let roll1 = rng.next_u32() % 100;
        let check_is_known = tunnel_creation_success_rate < f64::from(roll1);
        if check_is_known && self.num_tunnels_agreed == 0 && self.num_tunnels_declined == 0 {
            return true;
        }

        let total = u64::from(self.num_tunnels_agreed) + u64::from(self.num_tunnels_declined);

        let is_bad = if total > 0 {
            let roll2 = u64::from(rng.next_u32()) % total;
            u64::from(self.num_tunnels_agreed) < roll2
        } else if self.num_tunnels_non_replied >= 1.0 {
            // i2pd: `isBad = m_ProfilesRng () % (int)m_NumTunnelsNonReplied;`
            //
            // Эквивалент: «rng() % floor(non_replied) != 0».
            // Считаем в f64: и rng(), и floor-значение представимы
            // точно, `%` для f64 здесь даёт тот же результат, что
            // целочисленный `%`. Никаких C-cast'ов.
            let n = f64::from(self.num_tunnels_non_replied.trunc());
            let r = f64::from(rng.next_u32());
            (r % n) != 0.0
        } else {
            // Сюда попадаем при `0 < non_replied < 1.0` (или ровно 0).
            // i2pd в этом случае уходит в `% 0` — UB. Возвращать
            // здесь «случайное» значение было бы маскировкой баги,
            // поэтому честно возвращаем false: «не считаем роутера
            // плохим по этому критерию».
            false
        };

        if is_bad {
            self.num_times_rejected += 1;
        } else {
            self.num_times_taken += 1;
        }
        is_bad
    }

    // --- private ---------------------------------------------------------

    const fn update_time(&mut self, now_s: u64) {
        self.last_update_time = now_s;
        self.is_updated = true;
    }
}

// --- персистентность -----------------------------------------------------

/// Каталог профилей внутри `datadir`
/// (`i2p::fs::HashedStorage ("peerProfiles", ...)`).
pub const PROFILES_DIR: &str = "peerProfiles";

/// Префикс файла профиля (`"profile-"`).
pub const PROFILE_PREFIX: &str = "profile-";

/// Расширение файла профиля (`"txt"`).
pub const PROFILE_SUFFIX: &str = ".txt";

/// Как часто обновлённые профили пишутся на диск
/// (`PEER_PROFILE_PERSIST_INTERVAL`, `Profiling.h:49`), с.
pub const PEER_PROFILE_PERSIST_INTERVAL: u64 = 1320;

/// Подкаталог профиля: `p<первый символ base64>`.
///
/// Как `fs::HashedStorage` для netDb, но с префиксом `p`
/// (`Profiling.cpp:22`).
#[must_use]
pub fn subdir_for(ident: &IdentHash) -> String {
    let encoded = ident.to_base64();
    let first = encoded.chars().next().unwrap_or('A');
    format!("p{first}")
}

/// Имя файла: `profile-<base64>.txt`.
#[must_use]
pub fn file_name_for(ident: &IdentHash) -> String {
    format!("{PROFILE_PREFIX}{}{PROFILE_SUFFIX}", ident.to_base64())
}

/// Полный путь профиля в хранилище с корнем `root`
/// (= `datadir/peerProfiles`).
#[must_use]
pub fn path_for(root: &Path, ident: &IdentHash) -> PathBuf {
    root.join(subdir_for(ident)).join(file_name_for(ident))
}

/// Поля INI-профиля, которые читает и пишет i2pd
/// (`RouterProfile::Save`/`Load`, `Profiling.cpp:75-180`).
///
/// `stan`-секция не портирована: в [`RouterProfile`] нет её полей.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct ProfileIni {
    /// `lastupdatetimestamp` (0 — в файле не было).
    pub last_update_time: u64,
    /// `lastunreachabletime`.
    pub last_unreachable_time: u64,
    /// `[participation] agreed`.
    pub agreed: u32,
    /// `[participation] declined`.
    pub declined: u32,
    /// `[participation] nonreplied`.
    pub non_replied: f32,
    /// `[usage] taken`.
    pub taken: u32,
    /// `[usage] rejected`.
    pub rejected: u32,
    /// `[usage] connected`.
    pub connected: bool,
    /// `[usage] duplicated`.
    pub duplicated: bool,
}

/// Разбирает INI-профиль.
///
/// Повторяет `RouterProfile::Load` (`Profiling.cpp:115-170`): ключи
/// чтятся из секций `participation`/`usage`, неизвестные ключи и
/// секции (`stan`, будущие) игнорируются. Отличие в ошибках: i2pd
/// ловит исключение boost и оставляет профиль пустым, мы возвращаем
/// [`I2PError::Malformed`], чтобы вызывающий залогировал причину, а
/// фаззер увидел её как отказ парсера.
///
/// # Errors
///
/// - [`I2PError::Malformed`] — строка не `key=value`/`[section]` или
///   число/bool не разбирается;
/// - [`I2PError::Malformed`] — `nonreplied` отрицательный или
///   не-конечный: i2pd принял бы такое значение, а следующее
///   `(int)m_NumTunnelsNonReplied` в `IsBad` — UB
///   (`Profiling.cpp:289`).
pub fn parse_profile_ini(text: &str) -> Result<ProfileIni, I2PError> {
    let mut ini = ProfileIni::default();
    let mut section = "";
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some(name) = rest.strip_suffix(']') else {
                return Err(I2PError::Malformed("profile ini: section без `]`"));
            };
            section = match name.trim() {
                "participation" => "participation",
                "usage" => "usage",
                _ => "other",
            };
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(I2PError::Malformed("profile ini: строка без `=`"));
        };
        let key = key.trim();
        let value = value.trim();
        match (section, key) {
            ("", "lastupdatetimestamp") => ini.last_update_time = parse_u64(value)?,
            ("", "lastunreachabletime") => ini.last_unreachable_time = parse_u64(value)?,
            ("participation", "agreed") => ini.agreed = parse_u32(value)?,
            ("participation", "declined") => ini.declined = parse_u32(value)?,
            ("participation", "nonreplied") => {
                let parsed = value
                    .parse::<f32>()
                    .map_err(|_| I2PError::Malformed("profile ini: nonreplied"))?;
                if !parsed.is_finite() || parsed < 0.0 {
                    return Err(I2PError::Malformed("profile ini: nonreplied вне диапазона"));
                }
                ini.non_replied = parsed;
            }
            ("usage", "taken") => ini.taken = parse_u32(value)?,
            ("usage", "rejected") => ini.rejected = parse_u32(value)?,
            ("usage", "connected") => ini.connected = parse_bool(value)?,
            ("usage", "duplicated") => ini.duplicated = parse_bool(value)?,
            // `stan` и неизвестные ключи: i2pd читает `stan` при
            // наличии, у нас этих полей нет. Устаревший `lastupdatetime`
            // (`%Y-%b-%d %H:%M:%S`) i2pd берёт только при отсутствии
            // `lastupdatetimestamp`; формат не поддержан, профиль с ним
            // останется с текущим временем.
            _ => {}
        }
    }
    Ok(ini)
}

fn parse_u64(value: &str) -> Result<u64, I2PError> {
    value
        .parse()
        .map_err(|_| I2PError::Malformed("profile ini: ожидалось целое"))
}

fn parse_u32(value: &str) -> Result<u32, I2PError> {
    value
        .parse()
        .map_err(|_| I2PError::Malformed("profile ini: ожидалось целое"))
}

/// `boost::property_tree` читает bool как `true/false/1/0`.
fn parse_bool(value: &str) -> Result<bool, I2PError> {
    match value {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(I2PError::Malformed("profile ini: ожидался bool")),
    }
}

/// Сериализует профиль в INI так, как это делает
/// `RouterProfile::Save` (`Profiling.cpp:75-113`).
///
/// `nonreplied` пишется через `Display` (короткая точная запись); i2pd
/// печатает `float` с точностью 6 значащих цифр. Оба варианта читаются
/// `boost::property_tree`, а файл — локальный кэш, не проводной формат.
#[must_use]
pub fn render_profile_ini(profile: &RouterProfile) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(out, "lastupdatetimestamp={}", profile.last_update_time());
    if profile.last_unreachable_time() != 0 {
        let _ = writeln!(
            out,
            "lastunreachabletime={}",
            profile.last_unreachable_time()
        );
    }
    out.push_str("\n[participation]\n");
    let _ = writeln!(out, "agreed={}", profile.num_tunnels_agreed());
    let _ = writeln!(out, "declined={}", profile.num_tunnels_declined());
    let _ = writeln!(out, "nonreplied={}", profile.num_tunnels_non_replied());
    out.push_str("\n[usage]\n");
    let _ = writeln!(out, "taken={}", profile.num_times_taken());
    let _ = writeln!(out, "rejected={}", profile.num_times_rejected());
    let _ = writeln!(out, "connected={}", profile.has_connected());
    if profile.is_duplicated() {
        out.push_str("duplicated=true\n");
    }
    out
}

/// Файловое хранилище профилей: `datadir/peerProfiles/p<C>/profile-<id>.txt`.
///
/// Мост между [`RouterProfile`] и диском, как `g_ProfilesStorage` в
/// i2pd. Решения о том, **что** и **когда** сохранять, принимает
/// [`crate::NetDb`] (`PersistProfiles`/`SaveProfiles`), сюда вынесены
/// только `Save`, `Load` и удаление старых файлов.
#[derive(Debug, Clone)]
pub struct ProfileStore {
    root: PathBuf,
}

impl ProfileStore {
    /// Хранилище в `<datadir>/peerProfiles`.
    #[must_use]
    pub fn new(datadir: &Path) -> Self {
        Self {
            root: datadir.join(PROFILES_DIR),
        }
    }

    /// Корень хранилища.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Читает профиль (`RouterProfile::Load`, `Profiling.cpp:115-180`).
    ///
    /// Нет файла или он битый — пустой профиль: i2pd логирует и
    /// оставляет defaults. `now_s` нужен для проверки срока годности
    /// (`PEER_PROFILE_EXPIRATION_TIMEOUT`).
    #[must_use]
    pub fn load(&self, ident: &IdentHash, now_s: u64) -> RouterProfile {
        let path = path_for(&self.root, ident);
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                tracing::debug!(path = %path.display(), "profiling: профиля ещё нет");
                return RouterProfile::new(now_s);
            }
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "profiling: профиль не прочитан");
                return RouterProfile::new(now_s);
            }
        };
        let ini = match parse_profile_ini(&text) {
            Ok(ini) => ini,
            Err(error) => {
                tracing::warn!(path = %path.display(), %error, "profiling: битый профиль");
                return RouterProfile::new(now_s);
            }
        };
        let mut profile = RouterProfile::new(now_s);
        // `RouterProfile::Load` (`Profiling.cpp:133-172`): timestamp
        // применяется, только если профиль не устарел; иначе
        // `*this = RouterProfile ()`, то есть свежий профиль с
        // `last_update_time = now_s`.
        if ini.last_update_time != 0
            && now_s.wrapping_sub(ini.last_update_time) < PEER_PROFILE_EXPIRATION_TIMEOUT
        {
            profile.set_last_update_time(ini.last_update_time);
            profile.apply_persisted(&ini);
        }
        profile.set_updated(false);
        profile
    }

    /// Пишет профиль (`RouterProfile::Save`, `Profiling.cpp:75-113`).
    ///
    /// # Errors
    ///
    /// [`I2PError::Io`] — каталог/файл не создаётся.
    pub fn save(&self, ident: &IdentHash, profile: &RouterProfile) -> Result<(), I2PError> {
        let path = path_for(&self.root, ident);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)
                .map_err(|error| I2PError::Io(format!("{}: {error}", dir.display())))?;
        }
        fs::write(&path, render_profile_ini(profile))
            .map_err(|error| I2PError::Io(format!("{}: {error}", path.display())))
    }

    /// Удаляет файлы профилей с mtime старше
    /// [`PEER_PROFILE_EXPIRATION_TIMEOUT`] (`DeleteFilesFromDisk`,
    /// `Profiling.cpp:387-405`). Возвращает число удалённых.
    pub fn delete_expired_files(&self, now_s: u64) -> usize {
        let mut removed = 0;
        let Ok(dirs) = fs::read_dir(&self.root) else {
            return 0;
        };
        for dir in dirs.flatten() {
            if !dir.path().is_dir() {
                continue;
            }
            let Ok(files) = fs::read_dir(dir.path()) else {
                continue;
            };
            for file in files.flatten() {
                let path = file.path();
                let name = file.file_name();
                let name = name.to_string_lossy();
                if !name.starts_with(PROFILE_PREFIX) || !name.ends_with(PROFILE_SUFFIX) {
                    continue;
                }
                let Ok(metadata) = file.metadata() else {
                    tracing::warn!(path = %path.display(), "profiling: не удалось stat()");
                    continue;
                };
                let Ok(modified) = metadata.modified() else {
                    continue;
                };
                let Ok(mtime) = modified.duration_since(UNIX_EPOCH) else {
                    continue;
                };
                let mtime = mtime.as_secs();
                // `DeleteFilesFromDisk` (`Profiling.cpp:397`):
                // `now - st_mtime >= TIMEOUT`, где оба — `time_t`
                // (знаковый). Файл «из будущего» даёт отрицательную
                // разницу и не удаляется.
                let expired = now_s
                    .checked_sub(mtime)
                    .is_some_and(|age| age >= PEER_PROFILE_EXPIRATION_TIMEOUT);
                if expired {
                    tracing::debug!(path = %path.display(), "profiling: старый профиль удалён");
                    if fs::remove_file(&path).is_ok() {
                        removed += 1;
                    }
                }
            }
        }
        removed
    }
}

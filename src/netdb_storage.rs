//! Хранилище netDb: `RouterInfo` пиров и их профили.
//!
//! WANTS.txt п.2: пользователь библиотеки сам решает, где хранить пиров —
//! в памяти, на диске (файл на пира или одна БД вроде sqlite) или во
//! внешнем API (S3). Поэтому netDb не держит `HashMap` напрямую, а ходит
//! через трейт [`NetDbStorage`]; [`MemoryStorage`] — реализация по
//! умолчанию, повторяющая поведение прежней внутренней мапы.
//!
//! Зачем трейт нужен ещё и транспортам: проверка `RouterInfo` из
//! `SessionConfirmed` (`NTCP2.cpp:1078-1087`, `SSU2Session.cpp:1397-1413`)
//! сравнивает присланный RI с уже лежащим в netDb и смотрит профиль пира
//! (`Duplicated`). Транспортный пул работает в своей задаче, поэтому
//! получает тот же `Arc<dyn NetDbStorage>`, что и [`crate::NetDb`], через
//! [`crate::TransportPool::attach_netdb`].
//!
//! ## Контракт
//!
//! - Все методы потокобезопасны (`Send + Sync`) и не блокируют надолго:
//!   их зовут из задачи пула и из цикла роутера.
//! - [`NetDbStorage::get`] возвращает `Arc<FullRouterInfo>`: копия RI
//!   неизменяема, поэтому читатель не держит блокировку хранилища.
//! - [`NetDbStorage::insert`] — атомарная вставка «новее по timestamp
//!   заменяет» (i2pd `RouterInfo::IsNewer`/`m_RouterInfos.insert`).
//! - [`NetDbStorage::update_profile`] вызывает замыкание ровно один раз.
//! - [`NetDbStorage::mark_duplicated`] не трогает `last_access_time`:
//!   в i2pd `RouterProfile::Duplicated` вызывается из
//!   `UpdateRouterProfile`, который время не обновляет.
//!
//! Динамический флаг `RouterInfo::m_IsUnreachable` сюда не входит: это
//! runtime-состояние [`crate::NetDb`], в wire-формат оно не пишется и в
//! хранилище пиров ему не место.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard},
};

use crate::{IdentHash, profiling::RouterProfile, router_info::FullRouterInfo};

/// Хранилище `RouterInfo` и профилей пиров.
///
/// Реализации обязаны быть потокобезопасными: один экземпляр делят
/// [`crate::NetDb`] и транспортные пулы.
pub trait NetDbStorage: std::fmt::Debug + Send + Sync {
    /// `RouterInfo` по `IdentHash`.
    fn get(&self, ident: &IdentHash) -> Option<Arc<FullRouterInfo>>;

    /// Снимок всех RI. Порядок не гарантирован.
    fn snapshot(&self) -> Vec<(IdentHash, Arc<FullRouterInfo>)>;

    /// Есть ли RI с таким `IdentHash`.
    fn contains(&self, ident: &IdentHash) -> bool;

    /// Сколько RI в хранилище.
    fn len(&self) -> usize;

    /// Хранилище пусто?
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Вставляет RI. Решение «новее или нет» принимает вызывающий
    /// (см. [`Self::insert`]).
    fn put(&self, ri: Arc<FullRouterInfo>);

    /// Вставляет RI по правилу i2pd `RouterInfo::IsNewer`: запись с
    /// большим `timestamp` заменяет имеющуюся, равная или старая —
    /// игнорируется. Возвращает `true`, если запись изменилась.
    fn insert(&self, ri: Arc<FullRouterInfo>) -> bool {
        let ident = *ri.ident_hash();
        if self
            .get(&ident)
            .is_some_and(|existing| existing.body().timestamp >= ri.body().timestamp)
        {
            return false;
        }
        self.put(ri);
        true
    }

    /// Удаляет RI, возвращая его, если он был.
    fn remove(&self, ident: &IdentHash) -> Option<Arc<FullRouterInfo>>;

    /// Удаляет все RI.
    fn clear(&self);

    /// Оставляет RI, для которых `keep` вернул `true`.
    fn retain(&self, keep: &mut dyn FnMut(&IdentHash, &FullRouterInfo) -> bool);

    // --- профили пиров ---------------------------------------------------

    /// Копия профиля пира.
    fn profile(&self, ident: &IdentHash) -> Option<RouterProfile>;

    /// Есть ли профиль (`RouterInfo::HasProfile`).
    fn has_profile(&self, ident: &IdentHash) -> bool;

    /// Кол-во профилей (для очистки устаревших).
    fn profile_count(&self) -> usize;

    /// Применяет обновление к профилю, создавая его при необходимости.
    ///
    /// Создание выставляет `last_access_time = now_s`, как
    /// `GetRouterProfile` в i2pd. Замыкание вызывается ровно один раз.
    fn update_profile(
        &self,
        ident: &IdentHash,
        now_s: u64,
        update: &mut dyn FnMut(&mut RouterProfile),
    );

    /// Применяет обновление только к существующему профилю.
    ///
    /// Возвращает `false`, если профиля нет (i2pd `GetRouterProfile`
    /// без создания). Замыкание вызывается только при наличии.
    fn update_existing_profile(
        &self,
        ident: &IdentHash,
        update: &mut dyn FnMut(&mut RouterProfile),
    ) -> bool;

    /// Оставляет профили, для которых `keep` вернул `true`.
    fn retain_profiles(&self, keep: &mut dyn FnMut(&IdentHash, &RouterProfile) -> bool);

    /// Кладёт профиль, **только если его ещё нет**.
    ///
    /// Так `GetRouterProfile` (`Profiling.cpp:296-299`) публикует
    /// результат `RouterProfile::Load`: `g_Profiles.emplace` не
    /// затирает профиль, который успели обновить параллельно. `true`,
    /// если профиль вставлен.
    fn put_profile_if_absent(&self, ident: &IdentHash, profile: RouterProfile) -> bool;

    /// Обходит профили с правом изменения.
    ///
    /// Нужно `PersistProfiles` (`Profiling.cpp:349-372`): оно смотрит
    /// `IsUpdated`/`GetLastPersistTime` и сбрасывает флаг обновления.
    fn update_all_profiles(&self, update: &mut dyn FnMut(&IdentHash, &mut RouterProfile));

    /// Удаляет профиль, возвращает `true`, если он был.
    fn remove_profile(&self, ident: &IdentHash) -> bool;

    /// Помечает пира `Duplicated` (`RouterProfile::Duplicated`).
    ///
    /// Время профиля не меняется; если профиля не было (гонка с
    /// очисткой), он создаётся с `last_update_time = now_s`, как
    /// отложенное обновление в i2pd (`ApplyPostponedUpdates` →
    /// `GetRouterProfile`).
    fn mark_duplicated(&self, ident: &IdentHash, now_s: u64);

    /// Помечен ли пир `Duplicated`.
    fn profile_is_duplicated(&self, ident: &IdentHash) -> bool {
        self.profile(ident)
            .is_some_and(|profile| profile.is_duplicated())
    }
}

/// Хранилище в памяти — поведение прежнего `NetDb` с мапой.
///
/// RI хранятся как `Arc`, поэтому читатель забирает ссылку и отпускает
/// блокировку; профили — под обычным `Mutex`, как раньше.
#[derive(Debug, Default)]
pub struct MemoryStorage {
    routers: RwLock<HashMap<IdentHash, Arc<FullRouterInfo>>>,
    profiles: Mutex<HashMap<IdentHash, RouterProfile>>,
}

impl MemoryStorage {
    /// Пустое хранилище.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn read_routers(&self) -> RwLockReadGuard<'_, HashMap<IdentHash, Arc<FullRouterInfo>>> {
        self.routers.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write_routers(
        &self,
    ) -> std::sync::RwLockWriteGuard<'_, HashMap<IdentHash, Arc<FullRouterInfo>>> {
        self.routers.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_profiles(&self) -> MutexGuard<'_, HashMap<IdentHash, RouterProfile>> {
        self.profiles.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl NetDbStorage for MemoryStorage {
    fn get(&self, ident: &IdentHash) -> Option<Arc<FullRouterInfo>> {
        self.read_routers().get(ident).map(Arc::clone)
    }

    fn snapshot(&self) -> Vec<(IdentHash, Arc<FullRouterInfo>)> {
        self.read_routers()
            .iter()
            .map(|(ident, ri)| (*ident, Arc::clone(ri)))
            .collect()
    }

    fn contains(&self, ident: &IdentHash) -> bool {
        self.read_routers().contains_key(ident)
    }

    fn len(&self) -> usize {
        self.read_routers().len()
    }

    fn put(&self, ri: Arc<FullRouterInfo>) {
        self.write_routers().insert(*ri.ident_hash(), ri);
    }

    /// Атомарная вставка под одной блокировкой на запись.
    fn insert(&self, ri: Arc<FullRouterInfo>) -> bool {
        let ident = *ri.ident_hash();
        let mut routers = self.write_routers();
        if routers
            .get(&ident)
            .is_some_and(|existing| existing.body().timestamp >= ri.body().timestamp)
        {
            return false;
        }
        routers.insert(ident, ri);
        drop(routers);
        true
    }

    fn remove(&self, ident: &IdentHash) -> Option<Arc<FullRouterInfo>> {
        self.write_routers().remove(ident)
    }

    fn clear(&self) {
        self.write_routers().clear();
    }

    fn retain(&self, keep: &mut dyn FnMut(&IdentHash, &FullRouterInfo) -> bool) {
        self.write_routers().retain(|ident, ri| keep(ident, ri));
    }

    fn profile(&self, ident: &IdentHash) -> Option<RouterProfile> {
        self.lock_profiles().get(ident).cloned()
    }

    fn has_profile(&self, ident: &IdentHash) -> bool {
        self.lock_profiles().contains_key(ident)
    }

    fn profile_count(&self) -> usize {
        self.lock_profiles().len()
    }

    fn update_profile(
        &self,
        ident: &IdentHash,
        now_s: u64,
        update: &mut dyn FnMut(&mut RouterProfile),
    ) {
        let mut profiles = self.lock_profiles();
        let profile = profiles
            .entry(*ident)
            .or_insert_with(|| RouterProfile::new(now_s));
        profile.set_last_access_time(now_s);
        update(profile);
        drop(profiles);
    }

    fn update_existing_profile(
        &self,
        ident: &IdentHash,
        update: &mut dyn FnMut(&mut RouterProfile),
    ) -> bool {
        let mut profiles = self.lock_profiles();
        let Some(profile) = profiles.get_mut(ident) else {
            return false;
        };
        update(profile);
        drop(profiles);
        true
    }

    fn retain_profiles(&self, keep: &mut dyn FnMut(&IdentHash, &RouterProfile) -> bool) {
        self.lock_profiles()
            .retain(|ident, profile| keep(ident, profile));
    }

    fn put_profile_if_absent(&self, ident: &IdentHash, profile: RouterProfile) -> bool {
        let mut profiles = self.lock_profiles();
        if profiles.contains_key(ident) {
            return false;
        }
        profiles.insert(*ident, profile);
        true
    }

    fn update_all_profiles(&self, update: &mut dyn FnMut(&IdentHash, &mut RouterProfile)) {
        for (ident, profile) in self.lock_profiles().iter_mut() {
            update(ident, profile);
        }
    }

    fn remove_profile(&self, ident: &IdentHash) -> bool {
        self.lock_profiles().remove(ident).is_some()
    }

    fn mark_duplicated(&self, ident: &IdentHash, now_s: u64) {
        let mut profiles = self.lock_profiles();
        let profile = profiles
            .entry(*ident)
            .or_insert_with(|| RouterProfile::new(now_s));
        profile.set_duplicated();
        drop(profiles);
    }
}

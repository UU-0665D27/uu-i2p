//! Хранилище netDb на диске — раскладка i2pd.
//!
//! i2pd держит RI в `datadir/netDb/r<C>/routerInfo-<base64>.dat`
//! (`fs::HashedStorage`, `FS.cpp:275-360`): 64 подкаталога `r<символ
//! base64>` и файл `routerInfo-<ident base64>.dat` в каждом; base64 —
//! i2p-алфавит `A-Za-z0-9-~` с padding `=`
//! (`ByteStreamToBase64`, `Base.cpp:77-138`).
//!
//! Загрузка повторяет `NetDb::LoadRouterInfo` (`NetDb.cpp:532-557`):
//! RI принимается, если он не недостижим (`is_unreachable`: есть
//! валидные адреса, наш `netId`, есть `router.version`), не старше
//! `NETDB_MAX_OFFLINE_EXPIRATION_TIMEOUT` = 180 суток и его версия не
//! ниже [`NETDB_MIN_ALLOWED_VERSION`] (0.9.57), либо он high-bandwidth.
//! Файл, который не разобрался или не прошёл фильтр, удаляется — как
//! `m_Storage.Remove` в i2pd.
//!
//! Сохранение — `NetDb::SaveUpdated`/`PersistRouters`
//! (`NetDb.cpp:630-800`): пишем только изменившиеся RI и удаляем файлы
//! тех, кого больше нет в netDb. Истечение RI в самом netDb
//! (`SaveUpdated`) ещё не реализовано, поэтому просроченные записи
//! вычищаются только при следующей загрузке — по возрасту.
//!
//! Шов для тестов: [`Store`] принимает `datadir` и работает с файлами
//! (`datadir/netDb`); чистые решения — [`path_for`], [`is_loadable`],
//! [`reject_reason`] — отдельно, их гоняет фаззер
//! `fuzz/fuzz_targets/NetDbStore.rs`.
//!
//! ## Часы
//!
//! `now_ms` передаётся снаружи, как везде в библиотеке: фильтр по
//! возрасту RI детерминирован и проверяется тестами без системных
//! часов.

use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
};

use crate::{
    IdentHash,
    netdb::{NETDB_MAX_OFFLINE_EXPIRATION_TIMEOUT, NetDb},
    router_info::FullRouterInfo,
};

/// Минимальная версия RI без high-bandwidth caps
/// (`NETDB_MIN_ALLOWED_VERSION`, `NetDb.hpp:58`) — ре-экспорт для
/// симметрии с [`NETDB_MAX_OFFLINE_EXPIRATION_TIMEOUT`].
pub use crate::netdb::NETDB_MIN_ALLOWED_VERSION;

/// Имя каталога netDb внутри `datadir`.
pub const NETDB_DIR: &str = "netDb";

/// Префикс файла `RouterInfo`.
pub const ROUTER_INFO_PREFIX: &str = "routerInfo-";

/// Расширение файла `RouterInfo`.
pub const ROUTER_INFO_SUFFIX: &str = ".dat";

/// Подкаталог для идентификатора: `r<первый символ base64>`.
///
/// Base64 для 32 байт никогда не пуст, поэтому первый символ есть
/// всегда.
#[must_use]
pub fn subdir_for(ident: &IdentHash) -> String {
    let encoded = ident.to_base64();
    let first = encoded.chars().next().unwrap_or('A');
    format!("r{first}")
}

/// Имя файла: `routerInfo-<base64>.dat`.
#[must_use]
pub fn file_name_for(ident: &IdentHash) -> String {
    format!(
        "{ROUTER_INFO_PREFIX}{}{ROUTER_INFO_SUFFIX}",
        ident.to_base64()
    )
}

/// Полный путь RI в хранилище с корнем `root` (= `datadir/netDb`).
#[must_use]
pub fn path_for(root: &Path, ident: &IdentHash) -> PathBuf {
    root.join(subdir_for(ident)).join(file_name_for(ident))
}

/// Почему RI с диска не принимается (для логов).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// Нет валидных адресов, чужой `netId` или нет `router.version`
    /// (`RouterInfo::IsUnreachable`).
    Unreachable,
    /// RI старше [`NETDB_MAX_OFFLINE_EXPIRATION_TIMEOUT`].
    TooOld,
    /// Версия ниже [`NETDB_MIN_ALLOWED_VERSION`] и нет high-bandwidth caps.
    OldVersion,
}

/// Проходит ли RI фильтр загрузки `NetDb::LoadRouterInfo`.
///
/// `net_id` — `netId` нашей сети: чужой RI отбрасывается, как и
/// недостижимый.
#[must_use]
pub fn reject_reason(ri: &FullRouterInfo, now_ms: u64, net_id: i32) -> Option<RejectReason> {
    let body = ri.body();
    if body.is_unreachable(net_id) {
        return Some(RejectReason::Unreachable);
    }
    let max_age_ms =
        u64::try_from(NETDB_MAX_OFFLINE_EXPIRATION_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    if now_ms >= body.timestamp.saturating_add(max_age_ms) {
        return Some(RejectReason::TooOld);
    }
    let version_ok = body.version.is_some_and(|v| v >= NETDB_MIN_ALLOWED_VERSION);
    if !version_ok && !body.is_high_bandwidth() {
        return Some(RejectReason::OldVersion);
    }
    None
}

/// Принимается ли RI с диска (обратное к [`reject_reason`]).
#[must_use]
pub fn is_loadable(ri: &FullRouterInfo, now_ms: u64, net_id: i32) -> bool {
    reject_reason(ri, now_ms, net_id).is_none()
}

/// Итог [`Store::load`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LoadResult {
    /// Принятые RI (в netDb их кладёт [`Store::load_into`]).
    pub routers: Vec<FullRouterInfo>,
    /// Отвергнуто фильтром (файл удалён).
    pub rejected: usize,
    /// Не разобралось (файл удалён).
    pub malformed: usize,
    /// Не прочиталось с диска (файл оставлен).
    pub unreadable: usize,
}

/// Итог [`Store::sync`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SyncReport {
    /// Записано файлов (новые и обновлённые).
    pub saved: usize,
    /// Удалено файлов (RI больше нет в netDb).
    pub removed: usize,
}

/// Хранилище netDb на диске.
///
/// `saved` — timestamp'ы уже записанных RI: [`Self::sync`] пишет только
/// изменившиеся (как `m_RouterInfos` + `PersistRouters` в i2pd).
#[derive(Debug)]
pub struct Store {
    root: PathBuf,
    saved: HashMap<IdentHash, u64>,
}

impl Store {
    /// Хранилище в `<datadir>/netDb`.
    #[must_use]
    pub fn new(datadir: &Path) -> Self {
        Self {
            root: datadir.join(NETDB_DIR),
            saved: HashMap::new(),
        }
    }

    /// Корень хранилища.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Сколько RI известно хранилищу (после [`Self::load`]/[`Self::sync`]).
    #[must_use]
    pub fn saved_len(&self) -> usize {
        self.saved.len()
    }

    /// Читает все RI из хранилища.
    ///
    /// Файлы, которые не разобрались или не прошли [`is_loadable`],
    /// удаляются (как `NetDb::LoadRouterInfo`). Нет каталога — пустой
    /// результат, не ошибка.
    pub fn load(&mut self, now_ms: u64, net_id: i32) -> LoadResult {
        let mut result = LoadResult::default();
        let Some(dirs) = read_dir(&self.root) else {
            return result;
        };
        for dir in dirs {
            if !dir.is_dir() {
                continue;
            }
            let Some(files) = read_dir(&dir) else {
                continue;
            };
            for file in files {
                if !file.is_file() {
                    continue;
                }
                if !is_router_info_file(&file) {
                    continue;
                }
                let bytes = match fs::read(&file) {
                    Ok(bytes) => bytes,
                    Err(error) => {
                        tracing::warn!(path = %file.display(), %error, "netdb: RI не прочитан");
                        result.unreadable += 1;
                        continue;
                    }
                };
                let ri = match FullRouterInfo::from_buffer(&bytes) {
                    Ok(ri) => ri,
                    Err(error) => {
                        tracing::warn!(path = %file.display(), %error, "netdb: битый RI удалён");
                        remove_file(&file);
                        result.malformed += 1;
                        continue;
                    }
                };
                if let Some(reason) = reject_reason(&ri, now_ms, net_id) {
                    tracing::debug!(
                        path = %file.display(),
                        ?reason,
                        "netdb: RI не принят и удалён"
                    );
                    remove_file(&file);
                    result.rejected += 1;
                    continue;
                }
                self.saved.insert(*ri.ident_hash(), ri.body().timestamp);
                result.routers.push(ri);
            }
        }
        result
    }

    /// Загружает RI прямо в netDb, пропуская собственный `own`.
    ///
    /// Свой RI i2pd в хранилище не держит (`NetDb::Start` удаляет его из
    /// `m_RouterInfos` и кладёт отдельно), поэтому файл с `own` (например,
    /// оставшийся от старого запуска) не подхватываем.
    pub fn load_into(
        &mut self,
        netdb: &mut NetDb,
        own: &IdentHash,
        now_ms: u64,
        net_id: i32,
    ) -> LoadResult {
        let mut result = self.load(now_ms, net_id);
        result.routers.retain(|ri| ri.ident_hash() != own);
        for ri in &result.routers {
            netdb.add_router_info(ri.clone());
        }
        result
    }

    /// Записывает RI в хранилище.
    ///
    /// Каталоги создаются, файл перезаписывается. Права — как у i2pd
    /// (`RouterInfo::SaveToFile`): обычный файл, каталог `netDb`
    /// защищён правами `datadir`.
    ///
    /// # Errors
    ///
    /// Ошибки файловой системы (`create_dir_all`/`write`), плюс
    /// [`crate::I2PError::Malformed`], если RI не сериализуется в
    /// wire-буфер.
    pub fn save(&mut self, ri: &FullRouterInfo) -> crate::Result<()> {
        let ident = *ri.ident_hash();
        let path = path_for(&self.root, &ident);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)
                .map_err(|error| crate::I2PError::Io(format!("{}: {error}", dir.display())))?;
        }
        let bytes = ri.to_buffer()?;
        fs::write(&path, &bytes)
            .map_err(|error| crate::I2PError::Io(format!("{}: {error}", path.display())))?;
        self.saved.insert(ident, ri.body().timestamp);
        Ok(())
    }

    /// Синхронизирует хранилище с netDb.
    ///
    /// Пишет RI, которых нет на диске или у которых изменился
    /// `timestamp`; удаляет файлы RI, отсутствующих в netDb (i2pd
    /// `SaveUpdated`: просроченные и недостижимые вычищаются из
    /// `m_RouterInfos`, затем `PersistRouters` делает `remove`).
    ///
    /// `own` не сохраняется и не удаляется: в i2pd свой RI пропускается
    /// в `SaveUpdated` (`r == own`, `NetDb.cpp:676`), а его файл с диска
    /// не связан с `m_RouterInfos` и потому не попадает в
    /// `removeFromDisk`.
    ///
    /// Ошибка одного файла не прерывает остальные: она логируется,
    /// остальные файлы синхронизируются.
    pub fn sync(&mut self, netdb: &NetDb, own: &IdentHash) -> SyncReport {
        let mut report = SyncReport::default();
        for (ident, ri) in netdb.iter() {
            // Недостижимый RI (истёк, старая версия, будущий timestamp)
            // i2pd удаляет с диска, но оставляет в памяти
            // (`NetDb.cpp:727-731`). Если он позже «оживёт», `saved`
            // уже пуст и файл запишется заново.
            if !netdb.is_reachable(ri.as_ref()) {
                if self.saved.remove(&ident).is_some() {
                    let path = path_for(&self.root, &ident);
                    remove_file(&path);
                    report.removed += 1;
                }
                continue;
            }
            if self.saved.get(&ident) == Some(&ri.body().timestamp) {
                continue;
            }
            match self.save(ri.as_ref()) {
                Ok(()) => report.saved += 1,
                Err(error) => {
                    tracing::warn!(
                        ident = %ident.to_base64(),
                        %error,
                        "netdb: RI не сохранён"
                    );
                }
            }
        }

        let stale: Vec<IdentHash> = self
            .saved
            .keys()
            .filter(|ident| *ident != own && !netdb.contains(ident))
            .copied()
            .collect();
        for ident in stale {
            let path = path_for(&self.root, &ident);
            match fs::remove_file(&path) {
                Ok(()) => report.removed += 1,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => {
                    tracing::warn!(path = %path.display(), %error, "netdb: файл не удалён");
                }
            }
            self.saved.remove(&ident);
        }
        report
    }
}

fn is_router_info_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| {
            name.starts_with(ROUTER_INFO_PREFIX) && name.ends_with(ROUTER_INFO_SUFFIX)
        })
}

fn read_dir(path: &Path) -> Option<Vec<PathBuf>> {
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "netdb: каталог не прочитан");
            return None;
        }
    };
    Some(entries.filter_map(|e| e.ok().map(|e| e.path())).collect())
}

fn remove_file(path: &Path) {
    if let Err(error) = fs::remove_file(path)
        && error.kind() != io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), %error, "netdb: файл не удалён");
    }
}

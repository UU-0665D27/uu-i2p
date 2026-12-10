#![no_main]

//! Фаззинг хранилища netDb (`src/netdb_store.rs`).
//!
//! libfuzzer подаёт произвольные байты как содержимое
//! `netDb/r*/routerInfo-*.dat`. Проверяются инварианты, а не только
//! отсутствие паник:
//!
//! - `path_for` тотален и не выходит за корень: подкаталог — ровно
//!   `r<первый символ base64>`, имя — `routerInfo-<base64>.dat`, без
//!   `/`, `\` и `..` (иначе файл из сети уехал бы в чужой каталог);
//! - `subdir_for` согласован с `file_name_for` (первый символ);
//! - если буфер разобрался как `FullRouterInfo`, то `to_buffer`
//!   стабилен при повторном разборе, а `reject_reason` детерминирован:
//!   `is_loadable` = `reject_reason(...).is_none()`;
//! - при `now_ms == 0` RI не может быть «слишком старым»;
//! - фильтр по возрасту монотонен: отвергнутый как `TooOld` остаётся
//!   `TooOld` при любом более позднем `now_ms`;
//! - `OldVersion` — ровно случай «версия ниже порога и нет
//!   high-bandwidth caps» (`NetDb.cpp:720`);
//! - чужой `netId` всегда даёт `Unreachable`.

use libfuzzer_sys::fuzz_target;
use uu_i2p::{
    IdentHash, RejectReason,
    netdb::NETDB_MAX_OFFLINE_EXPIRATION_TIMEOUT,
    netdb_store::{
        NETDB_MIN_ALLOWED_VERSION, file_name_for, is_loadable, path_for, reject_reason, subdir_for,
    },
    router_info::FullRouterInfo,
};

fuzz_target!(|data: &[u8]| {
    // ---- раскладка ---------------------------------------------------
    if let Some(ident) = IdentHash::from_slice(data) {
        let dir = subdir_for(&ident);
        let name = file_name_for(&ident);
        let path = path_for(std::path::Path::new("/root/netDb"), &ident);

        assert!(dir.starts_with('r'));
        assert_eq!(dir.chars().count(), 2, "r<base64-символ>");
        let first = dir.chars().nth(1).expect("символ подкаталога");
        assert!(
            name.starts_with(&format!("routerInfo-{first}")),
            "имя и подкаталог из одного base64: {name} / {dir}"
        );
        assert!(name.ends_with(".dat"));
        assert!(!name.contains('/') && !name.contains('\\') && !name.contains(".."));
        assert!(!dir.contains('/') && !dir.contains('\\') && !dir.contains(".."));
        assert_eq!(
            path.file_name().and_then(|n| n.to_str()),
            Some(name.as_str())
        );
        assert_eq!(
            path.parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str()),
            Some(dir.as_str())
        );
    }

    // ---- фильтр загрузки ---------------------------------------------
    let Ok(ri) = FullRouterInfo::from_buffer(data) else {
        return;
    };

    let canonical = ri.to_buffer().expect("каноническая запись RI");
    let again = FullRouterInfo::from_buffer(&canonical).expect("повторный разбор RI");
    assert_eq!(again.to_buffer().expect("повторная запись"), canonical);
    assert_eq!(again.ident_hash(), ri.ident_hash());

    let net_id = 2;
    let reason = reject_reason(&ri, 0, net_id);
    assert_eq!(is_loadable(&ri, 0, net_id), reason.is_none());
    assert_ne!(
        reason,
        Some(RejectReason::TooOld),
        "при now_ms = 0 RI не бывает старым"
    );

    // Чужой netId — всегда Unreachable.
    assert_eq!(
        reject_reason(&ri, 0, net_id.wrapping_add(1)),
        Some(RejectReason::Unreachable)
    );

    // Дальше — только для достижимого RI: `Unreachable` проверяется
    // первым (`NetDb.cpp:535`) и перекрывает возраст/версию.
    if reason != Some(RejectReason::Unreachable) {
        // Монотонность по времени: TooOld не «протухает обратно».
        let max_age = u64::try_from(NETDB_MAX_OFFLINE_EXPIRATION_TIMEOUT.as_millis())
            .expect("180 суток в мс");
        let boundary = ri.body().timestamp.saturating_add(max_age);
        assert_eq!(
            reject_reason(&ri, boundary, net_id),
            Some(RejectReason::TooOld)
        );
        let later = boundary.saturating_add(1);
        assert_eq!(
            reject_reason(&ri, later, net_id),
            Some(RejectReason::TooOld)
        );

        // Правило версии.
        let old = ri
            .body()
            .version
            .is_some_and(|v| v < NETDB_MIN_ALLOWED_VERSION);
        if old && !ri.body().is_high_bandwidth() {
            assert_eq!(
                reject_reason(&ri, 0, net_id),
                Some(RejectReason::OldVersion)
            );
        } else {
            assert_ne!(
                reject_reason(&ri, 0, net_id),
                Some(RejectReason::OldVersion)
            );
        }
    }
});

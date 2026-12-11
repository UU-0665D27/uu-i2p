//! Тесты хранилища netDb (`src/netdb_store.rs`): раскладка i2pd,
//! фильтр загрузки и синхронизация с [`NetDb`].
//!
//! Чистые функции (`path_for`, `is_loadable`, `reject_reason`) — те же,
//! что гоняет фаззер `fuzz/fuzz_targets/NetDbStore.rs`; файловые
//! (`Store::load`/`save`/`sync`) проверяются на временном каталоге.

#[cfg(test)]
mod tests {
    use std::{
        fs,
        path::{Path, PathBuf},
    };

    use uu_i2p::netdb_store::{
        RejectReason, file_name_for, is_loadable, path_for, reject_reason, subdir_for,
    };
    use uu_i2p::{
        I2PAddress, I2PTag, IdentHash, NetDb, NetDbStore,
        netdb::NETDB_MAX_OFFLINE_EXPIRATION_TIMEOUT,
        private_keys::I2PPrivateKeys,
        router_info::{FullRouterInfo, RouterInfo, RouterInfoCaps},
    };

    /// Временный каталог, удаляемый при выходе.
    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            let path = std::env::temp_dir().join(format!(
                "uu-i2p-netdb-{tag}-{}-{:016x}",
                std::process::id(),
                rand::random::<u64>()
            ));
            fs::create_dir_all(&path).expect("временный каталог создаётся");
            Self { path }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    /// RI с опубликованным NTCP2-адресом, `netId` 2 и заданными
    /// версией/caps. `now` — только для timestamp'а в тестах «слишком
    /// старый».
    fn make_ri(timestamp: u64, version: u32, caps: &[u8]) -> FullRouterInfo {
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let body = RouterInfo::builder()
            .timestamp(timestamp)
            .caps(RouterInfoCaps::parse(caps))
            .version(version)
            .net_id(2)
            .add_address(I2PAddress::ntcp2_published(
                "127.0.0.1".parse().unwrap(),
                9000,
                I2PTag::from_array([0x11; 32]),
                [0x22; 16],
            ))
            .build();
        FullRouterInfo::from_keys(&keys, body).unwrap()
    }

    /// RI без адресов — `I2pdReachability` считает недостижимым.
    fn make_unreachable_ri(timestamp: u64) -> FullRouterInfo {
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let body = RouterInfo::builder()
            .timestamp(timestamp)
            .caps(RouterInfoCaps::parse(b"R"))
            .version(970)
            .net_id(2)
            .build();
        FullRouterInfo::from_keys(&keys, body).unwrap()
    }

    fn zeros_ident() -> IdentHash {
        IdentHash::from_array([0u8; 32])
    }

    // ---- раскладка i2pd ------------------------------------------------

    #[test]
    fn layout_matches_i2pd_hashed_storage() {
        // 32 нуля: 43 'A' + padding '=', подкаталог `rA`
        // (`ByteStreamToBase64`, `Base.cpp:77-138`).
        let ident = zeros_ident();
        let a43 = "A".repeat(43);
        assert_eq!(subdir_for(&ident), "rA");
        assert_eq!(file_name_for(&ident), format!("routerInfo-{a43}=.dat"));
        assert_eq!(
            path_for(Path::new("/data/netDb"), &ident),
            PathBuf::from(format!("/data/netDb/rA/routerInfo-{a43}=.dat"))
        );
    }

    #[test]
    fn subdir_uses_first_base64_char() {
        // 0xFF… → первый символ base64 `~`.
        let ident = IdentHash::from_array([0xff; 32]);
        assert_eq!(subdir_for(&ident), "r~");
        assert!(file_name_for(&ident).starts_with("routerInfo-~"));
    }

    // ---- фильтр загрузки -----------------------------------------------

    #[test]
    fn loadable_ri_passes() {
        let now = 1_700_000_000_000;
        let ri = make_ri(now, 970, b"R");
        assert_eq!(reject_reason(&ri, now, 2), None);
        assert!(is_loadable(&ri, now, 2));
    }

    #[test]
    fn unreachable_ri_is_rejected() {
        let now = 1_700_000_000_000;
        let ri = make_unreachable_ri(now);
        assert_eq!(reject_reason(&ri, now, 2), Some(RejectReason::Unreachable));
        // Чужой netId — тоже недостижим.
        let reachable = make_ri(now, 970, b"R");
        assert_eq!(
            reject_reason(&reachable, now, 3),
            Some(RejectReason::Unreachable)
        );
    }

    #[test]
    fn too_old_ri_is_rejected() {
        let now = 1_700_000_000_000;
        let max_age = u64::try_from(NETDB_MAX_OFFLINE_EXPIRATION_TIMEOUT.as_millis())
            .expect("180 суток в мс");
        let edge = make_ri(now - max_age + 1, 970, b"R");
        assert!(is_loadable(&edge, now, 2));
        let old = make_ri(now - max_age, 970, b"R");
        assert_eq!(reject_reason(&old, now, 2), Some(RejectReason::TooOld));
    }

    #[test]
    fn old_version_needs_high_bandwidth() {
        let now = 1_700_000_000_000;
        let low = make_ri(now, 900, b"R");
        assert_eq!(reject_reason(&low, now, 2), Some(RejectReason::OldVersion));
        let high = make_ri(now, 900, b"OR");
        assert!(is_loadable(&high, now, 2));
        // Ровно порог 0.9.57 без `O` — принимается.
        let edge = make_ri(now, 957, b"R");
        assert!(is_loadable(&edge, now, 2));
    }

    // ---- файловая часть -------------------------------------------------

    #[test]
    fn save_then_load_roundtrip() {
        let dir = TempDir::new("roundtrip");
        let mut store = NetDbStore::new(dir.path());
        let now = 1_700_000_000_000;
        let ri = make_ri(now, 970, b"R");
        let ident = *ri.ident_hash();

        store.save(&ri).expect("сохраняется");
        let path = path_for(store.root(), &ident);
        assert!(path.is_file(), "файл по раскладке i2pd: {path:?}");
        assert_eq!(fs::read(&path).unwrap(), ri.to_buffer().unwrap());

        let mut fresh = NetDbStore::new(dir.path());
        let loaded = fresh.load(now + 1_000, 2);
        assert_eq!(loaded.routers.len(), 1);
        assert_eq!(loaded.routers[0].ident_hash(), &ident);
        assert_eq!((loaded.rejected, loaded.malformed), (0, 0));
        assert_eq!(fresh.saved_len(), 1);
    }

    #[test]
    fn missing_root_is_empty_not_error() {
        let dir = TempDir::new("missing");
        let mut store = NetDbStore::new(&dir.path().join("nope"));
        let loaded = store.load(1_700_000_000_000, 2);
        assert!(matches!(loaded.routers.as_slice(), []));
        assert_eq!(loaded.unreadable + loaded.malformed + loaded.rejected, 0);
    }

    #[test]
    fn malformed_file_is_deleted() {
        let dir = TempDir::new("malformed");
        let mut store = NetDbStore::new(dir.path());
        let ident = zeros_ident();
        let path = path_for(store.root(), &ident);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"not a router info").unwrap();

        let loaded = store.load(1_700_000_000_000, 2);
        assert!(matches!(loaded.routers.as_slice(), []));
        assert_eq!(loaded.malformed, 1);
        assert!(!path.exists(), "битый файл удалён, как в i2pd");
    }

    #[test]
    fn rejected_file_is_deleted() {
        let dir = TempDir::new("rejected");
        let mut store = NetDbStore::new(dir.path());
        let now = 1_700_000_000_000;
        let ri = make_unreachable_ri(now);
        let path = path_for(store.root(), ri.ident_hash());
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, ri.to_buffer().unwrap()).unwrap();

        let loaded = store.load(now, 2);
        assert!(matches!(loaded.routers.as_slice(), []));
        assert_eq!(loaded.rejected, 1);
        assert!(!path.exists());
    }

    #[test]
    fn other_files_are_ignored() {
        let dir = TempDir::new("other");
        let mut store = NetDbStore::new(dir.path());
        let sub = store.root().join("rA");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("routerInfo-note.txt"), b"x").unwrap();
        fs::write(store.root().join("routing"), b"x").unwrap();

        let loaded = store.load(1_700_000_000_000, 2);
        assert!(matches!(loaded.routers.as_slice(), []));
        assert!(sub.join("routerInfo-note.txt").exists());
    }

    #[test]
    fn own_ri_is_not_loaded_into_netdb() {
        let dir = TempDir::new("own");
        let mut store = NetDbStore::new(dir.path());
        let now = 1_700_000_000_000;
        let own_ri = make_ri(now, 970, b"R");
        let own = *own_ri.ident_hash();
        store.save(&own_ri).expect("сохраняется");

        let mut db = NetDb::new();
        let loaded = store.load_into(&mut db, &own, now, 2);
        assert!(matches!(loaded.routers.as_slice(), []));
        assert_eq!(db.len(), 0);
        // Файл оставлен (i2pd тоже не трогает чужой/свой файл), но
        // `sync` его не считает своим и не удалит.
        assert!(path_for(store.root(), &own).exists());
        let report = store.sync(&db, &own);
        assert_eq!(report.removed, 0);
        assert!(path_for(store.root(), &own).exists());
    }

    #[test]
    fn load_into_fills_netdb() {
        let dir = TempDir::new("load-into");
        let mut store = NetDbStore::new(dir.path());
        let now = 1_700_000_000_000;
        let ri = make_ri(now, 970, b"R");
        let ident = *ri.ident_hash();
        store.save(&ri).unwrap();

        let mut db = NetDb::new();
        let loaded = store.load_into(&mut db, &zeros_ident(), now, 2);
        assert_eq!(loaded.routers.len(), 1);
        assert!(db.contains(&ident));
    }

    #[test]
    fn sync_writes_new_and_updated_only() {
        let dir = TempDir::new("sync");
        let mut store = NetDbStore::new(dir.path());
        let now = 1_700_000_000_000;
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let body = RouterInfo::builder()
            .timestamp(now)
            .caps(RouterInfoCaps::parse(b"R"))
            .version(970)
            .net_id(2)
            .add_address(I2PAddress::ntcp2_unpublished(
                9000,
                I2PTag::from_array([0x11; 32]),
                true,
                false,
            ))
            .build();
        let ri = FullRouterInfo::from_keys(&keys, body).unwrap();
        let ident = *ri.ident_hash();

        let mut db = NetDb::new();
        db.insert(ri);
        assert_eq!(store.sync(&db, &zeros_ident()).saved, 1);
        assert_eq!(
            store.sync(&db, &zeros_ident()).saved,
            0,
            "без изменений не перезаписываем"
        );

        // Более свежий RI того же роутера: подпись и identity те же.
        let body2 = RouterInfo::builder()
            .timestamp(now + 1_000)
            .caps(RouterInfoCaps::parse(b"R"))
            .version(970)
            .net_id(2)
            .add_address(I2PAddress::ntcp2_unpublished(
                9000,
                I2PTag::from_array([0x11; 32]),
                true,
                false,
            ))
            .build();
        let newer = FullRouterInfo::from_keys(&keys, body2).unwrap();
        assert!(db.insert(newer));
        assert_eq!(store.sync(&db, &zeros_ident()).saved, 1);
        assert_eq!(store.saved_len(), 1);

        // Пропавший из netDb RI удаляется с диска.
        db.clear();
        let report = store.sync(&db, &zeros_ident());
        assert_eq!(report.removed, 1);
        assert_eq!(store.saved_len(), 0);
        assert!(!path_for(store.root(), &ident).exists());
    }
    #[test]
    fn sync_removes_file_of_unreachable_ri_and_restores_it_on_revival() {
        let dir = TempDir::new("unreachable");
        let mut store = NetDbStore::new(dir.path());
        let now = 1_700_000_000_000;
        let ri = make_ri(now, 970, b"R");
        let ident = *ri.ident_hash();

        let mut db = NetDb::new();
        db.insert(ri);
        assert_eq!(store.sync(&db, &zeros_ident()).saved, 1);
        assert!(path_for(store.root(), &ident).exists());

        // Истёкший RI остаётся в памяти, но файл удаляется
        // (`NetDb.cpp:727-731`).
        assert!(db.set_unreachable(&ident, true, now / 1000));
        let report = store.sync(&db, &zeros_ident());
        assert_eq!(report.removed, 1);
        assert_eq!(report.saved, 0);
        assert_eq!(store.saved_len(), 0);
        assert!(!path_for(store.root(), &ident).exists());
        assert!(db.contains(&ident), "запись в памяти не удаляется");

        // «Оживший» RI пишется заново.
        assert!(db.set_unreachable(&ident, false, now / 1000));
        assert_eq!(store.sync(&db, &zeros_ident()).saved, 1);
        assert!(path_for(store.root(), &ident).exists());
    }
}

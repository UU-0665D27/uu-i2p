//! Тесты шва [`NetDbStorage`] (WANTS.txt п.2).
//!
//! Проверяем, что `NetDb` действительно ходит через трейт, а не в
//! собственную мапу: пользователь библиотеки должен иметь возможность
//! положить RI и профили на диск, в sqlite или отдать внешнему API,
//! не меняя код netDb.

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use uu_i2p::{
        AcceptAllReachability, I2PAddress, I2PTag, IdentHash, NetDb,
        netdb_storage::{MemoryStorage, NetDbStorage},
        private_keys::I2PPrivateKeys,
        profiling::RouterProfile,
        router_info::{FullRouterInfo, RouterInfo},
    };

    /// Хранилище-обёртка: делегирует в [`MemoryStorage`] и считает
    /// вызовы. Так видно, что netDb не держит RI у себя.
    #[derive(Debug)]
    struct CountingStorage {
        inner: MemoryStorage,
        puts: AtomicUsize,
        gets: AtomicUsize,
        profile_updates: AtomicUsize,
        duplicated: AtomicUsize,
    }

    impl CountingStorage {
        fn new() -> Self {
            Self {
                inner: MemoryStorage::new(),
                puts: AtomicUsize::new(0),
                gets: AtomicUsize::new(0),
                profile_updates: AtomicUsize::new(0),
                duplicated: AtomicUsize::new(0),
            }
        }
    }

    impl NetDbStorage for CountingStorage {
        fn get(&self, ident: &IdentHash) -> Option<Arc<FullRouterInfo>> {
            self.gets.fetch_add(1, Ordering::SeqCst);
            self.inner.get(ident)
        }

        fn snapshot(&self) -> Vec<(IdentHash, Arc<FullRouterInfo>)> {
            self.inner.snapshot()
        }

        fn contains(&self, ident: &IdentHash) -> bool {
            self.inner.contains(ident)
        }

        fn len(&self) -> usize {
            self.inner.len()
        }

        fn put(&self, ri: Arc<FullRouterInfo>) {
            self.puts.fetch_add(1, Ordering::SeqCst);
            self.inner.put(ri);
        }

        fn insert(&self, ri: Arc<FullRouterInfo>) -> bool {
            let changed = self.inner.insert(ri);
            if changed {
                self.puts.fetch_add(1, Ordering::SeqCst);
            }
            changed
        }

        fn remove(&self, ident: &IdentHash) -> Option<Arc<FullRouterInfo>> {
            self.inner.remove(ident)
        }

        fn clear(&self) {
            self.inner.clear();
        }

        fn retain(&self, keep: &mut dyn FnMut(&IdentHash, &FullRouterInfo) -> bool) {
            self.inner.retain(keep);
        }

        fn profile(&self, ident: &IdentHash) -> Option<RouterProfile> {
            self.inner.profile(ident)
        }

        fn has_profile(&self, ident: &IdentHash) -> bool {
            self.inner.has_profile(ident)
        }

        fn profile_count(&self) -> usize {
            self.inner.profile_count()
        }

        fn update_profile(
            &self,
            ident: &IdentHash,
            now_s: u64,
            update: &mut dyn FnMut(&mut RouterProfile),
        ) {
            self.profile_updates.fetch_add(1, Ordering::SeqCst);
            self.inner.update_profile(ident, now_s, update);
        }

        fn update_existing_profile(
            &self,
            ident: &IdentHash,
            update: &mut dyn FnMut(&mut RouterProfile),
        ) -> bool {
            self.profile_updates.fetch_add(1, Ordering::SeqCst);
            self.inner.update_existing_profile(ident, update)
        }

        fn retain_profiles(&self, keep: &mut dyn FnMut(&IdentHash, &RouterProfile) -> bool) {
            self.inner.retain_profiles(keep);
        }

        fn put_profile_if_absent(&self, ident: &IdentHash, profile: RouterProfile) -> bool {
            self.inner.put_profile_if_absent(ident, profile)
        }

        fn update_all_profiles(&self, update: &mut dyn FnMut(&IdentHash, &mut RouterProfile)) {
            self.inner.update_all_profiles(update);
        }

        fn remove_profile(&self, ident: &IdentHash) -> bool {
            self.inner.remove_profile(ident)
        }

        fn mark_duplicated(&self, ident: &IdentHash, now_s: u64) {
            self.duplicated.fetch_add(1, Ordering::SeqCst);
            self.inner.mark_duplicated(ident, now_s);
        }
    }

    fn make_ri(seed: u8, timestamp: u64) -> FullRouterInfo {
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let _ = seed;
        make_ri_with(&keys, timestamp)
    }

    fn make_ri_with(keys: &I2PPrivateKeys, timestamp: u64) -> FullRouterInfo {
        let body = RouterInfo::builder()
            .timestamp(timestamp)
            .version(970)
            .net_id(2)
            .add_address(I2PAddress::ntcp2_published(
                "127.0.0.1".parse().unwrap(),
                9000,
                I2PTag::from_array([0x11; 32]),
                [0x22; 16],
            ))
            .build();
        FullRouterInfo::from_keys(keys, body).unwrap()
    }

    fn netdb_with(storage: Arc<dyn NetDbStorage>) -> NetDb {
        NetDb::with_storage(AcceptAllReachability, storage)
    }

    #[test]
    fn netdb_routes_router_infos_through_storage() {
        let counting = Arc::new(CountingStorage::new());
        let storage: Arc<dyn NetDbStorage> = counting.clone();
        let db = netdb_with(Arc::clone(&storage));

        let ri = make_ri(1, 1_000);
        let ident = *ri.ident_hash();
        assert!(db.insert(ri));
        assert_eq!(counting.puts.load(Ordering::SeqCst), 1);
        assert_eq!(
            counting.inner.len(),
            1,
            "RI лежит в подставленном хранилище"
        );

        let got = db.get(&ident).expect("RI читается из хранилища");
        assert_eq!(got.body().timestamp, 1_000);
        assert!(counting.gets.load(Ordering::SeqCst) >= 1);

        assert_eq!(db.len(), 1);
        assert!(db.contains(&ident));
        assert_eq!(db.iter().count(), 1);

        assert!(db.remove(&ident).is_some());
        assert_eq!(counting.inner.len(), 0);
    }

    #[test]
    fn profiles_go_through_storage() {
        let counting = Arc::new(CountingStorage::new());
        let storage: Arc<dyn NetDbStorage> = counting.clone();
        let db = netdb_with(storage);
        let ident = *make_ri(2, 1_000).ident_hash();
        let now_s = 1_700_000_000;

        assert!(!db.has_profile(&ident));
        db.update_profile(&ident, now_s, |profile| {
            profile.set_unreachable(true, now_s);
        });
        assert_eq!(counting.profile_updates.load(Ordering::SeqCst), 1);
        assert!(db.has_profile(&ident));
        assert_eq!(
            counting.inner.profile(&ident).map(|p| p.last_update_time()),
            Some(now_s)
        );

        // `mark_duplicated` — отдельный путь трейта (SessionConfirmed).
        assert!(!db.profile_is_duplicated(&ident));
        counting.mark_duplicated(&ident, now_s);
        assert!(db.profile_is_duplicated(&ident));
        assert_eq!(counting.duplicated.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn storage_insert_keeps_newer_router_info() {
        let storage = MemoryStorage::new();
        let keys = I2PPrivateKeys::generate_default().unwrap();
        let make = |timestamp| Arc::new(make_ri_with(&keys, timestamp));
        let older = make(1_000);
        let newer = make(2_000);
        let same = make(2_000);
        let ident = *newer.ident_hash();

        assert!(storage.insert(Arc::clone(&older)));
        assert!(storage.insert(Arc::clone(&newer)), "новее — заменяет");
        assert!(
            !storage.insert(same),
            "равный timestamp не меняет запись (RouterInfo::IsNewer)"
        );
        assert!(
            !storage.insert(Arc::clone(&older)),
            "старый RI не затирает новый"
        );
        assert_eq!(storage.get(&ident).unwrap().body().timestamp, 2_000);
    }

    #[test]
    fn netdb_default_uses_memory_storage() {
        let db = NetDb::new();
        let ri = make_ri(4, 1_000);
        let ident = *ri.ident_hash();
        db.insert(ri);
        assert_eq!(db.get(&ident).unwrap().body().timestamp, 1_000);
    }
}

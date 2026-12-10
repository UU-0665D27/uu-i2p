//! Тесты ключевых файлов `datadir` (`src/bin/common/keys.rs`).
//!
//! Модуль бинарника подключается через `#[path]`, файловые функции
//! проверяются на временном каталоге; чистые `parse`/`to_bytes` — тем
//! же кодом, что гоняет фаззер `fuzz/fuzz_targets/Keys.rs`.

#[path = "../src/bin/common/keys.rs"]
mod keys;

use std::{
    fs,
    path::{Path, PathBuf},
};

use keys::{
    DESTINATION_KEYS, Error, NTCP2_KEYS_LEN, Ntcp2Keys, ROUTER_KEYS, SSU2_KEYS_LEN, Ssu2Keys,
    load_or_create_destination, load_or_create_ntcp2, load_or_create_router, load_or_create_ssu2,
};

/// Временный каталог, удаляемый при выходе.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "uu-i2p-keys-{tag}-{}-{:016x}",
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

#[test]
fn ntcp2_roundtrip() {
    let keys = Ntcp2Keys::generate();
    let bytes = keys.to_bytes();
    assert_eq!(bytes.len(), NTCP2_KEYS_LEN);
    let parsed = Ntcp2Keys::parse(&bytes).expect("разбирается");
    assert_eq!(parsed, keys);
    assert_eq!(parsed.public(), keys.public());
    // Приватный ключ восстанавливается из файла как есть.
    assert_eq!(bytes[32..64], *keys.private());
    assert_eq!(bytes[64..], keys.iv());
}

#[test]
fn ssu2_roundtrip() {
    let keys = Ssu2Keys::generate();
    let bytes = keys.to_bytes();
    assert_eq!(bytes.len(), SSU2_KEYS_LEN);
    let parsed = Ssu2Keys::parse(&bytes).expect("разбирается");
    assert_eq!(parsed, keys);
    assert_eq!(bytes[..32], *keys.public());
    assert_eq!(bytes[32..64], *keys.private());
    assert_eq!(bytes[64..], keys.intro());
}

#[test]
fn wrong_lengths_are_rejected() {
    for len in [0, 1, NTCP2_KEYS_LEN - 1, NTCP2_KEYS_LEN + 1, 1024] {
        let buf = vec![0u8; len];
        assert!(matches!(
            Ntcp2Keys::parse(&buf),
            Err(Error::Length {
                file: "ntcp2.keys",
                expected: NTCP2_KEYS_LEN,
                ..
            })
        ));
        if len != SSU2_KEYS_LEN {
            assert!(matches!(
                Ssu2Keys::parse(&buf),
                Err(Error::Length {
                    file: "ssu2.keys",
                    expected: SSU2_KEYS_LEN,
                    ..
                })
            ));
        }
    }
    // 80 байт — валидный `ntcp2.keys`, но не `ssu2.keys`.
    let buf = vec![0u8; NTCP2_KEYS_LEN];
    assert!(Ntcp2Keys::parse(&buf).is_ok());
    assert!(Ssu2Keys::parse(&buf).is_err());
}

#[test]
fn debug_does_not_leak_private_key() {
    let text = format!("{:?}", Ntcp2Keys::generate());
    assert!(text.contains("[redacted]"));
    let text = format!("{:?}", Ssu2Keys::generate());
    assert!(text.contains("[redacted]"));
}

#[test]
fn loads_existing_ntcp2_keys() {
    let dir = TempDir::new("ntcp2-reuse");
    let first = load_or_create_ntcp2(dir.path()).expect("создаётся");
    let second = load_or_create_ntcp2(dir.path()).expect("читается");
    assert_eq!(first, second);
    assert_eq!(
        fs::read(dir.path().join("ntcp2.keys"))
            .expect("файл есть")
            .len(),
        NTCP2_KEYS_LEN
    );
}

#[test]
fn loads_existing_ssu2_keys() {
    let dir = TempDir::new("ssu2-reuse");
    let first = load_or_create_ssu2(dir.path()).expect("создаётся");
    let second = load_or_create_ssu2(dir.path()).expect("читается");
    assert_eq!(first, second);
    assert_eq!(
        fs::read(dir.path().join("ssu2.keys"))
            .expect("файл есть")
            .len(),
        SSU2_KEYS_LEN
    );
}

#[test]
fn corrupt_transport_keys_are_replaced_like_i2pd() {
    let dir = TempDir::new("corrupt");
    fs::write(dir.path().join("ntcp2.keys"), b"short").expect("пишем битый файл");
    let keys = load_or_create_ntcp2(dir.path()).expect("пересоздаётся");
    assert_eq!(
        fs::read(dir.path().join("ntcp2.keys")).expect("файл есть"),
        keys.to_bytes()
    );

    fs::write(dir.path().join("ssu2.keys"), vec![0u8; 7]).expect("пишем битый файл");
    let keys = load_or_create_ssu2(dir.path()).expect("пересоздаётся");
    assert_eq!(
        fs::read(dir.path().join("ssu2.keys")).expect("файл есть"),
        keys.to_bytes()
    );
}

#[test]
fn router_identity_is_persistent() {
    let dir = TempDir::new("router-keys");
    let first = load_or_create_router(dir.path()).expect("создаётся");
    let second = load_or_create_router(dir.path()).expect("читается");
    assert_eq!(
        first.to_buffer().expect("сериализуется"),
        second.to_buffer().expect("сериализуется")
    );
    assert!(dir.path().join(ROUTER_KEYS).exists());
}

#[test]
fn corrupt_router_identity_is_not_overwritten() {
    let dir = TempDir::new("router-corrupt");
    let path = dir.path().join(ROUTER_KEYS);
    fs::write(&path, b"not a router.keys").expect("пишем битый файл");
    let error = load_or_create_router(dir.path()).expect_err("разбор падает");
    assert!(matches!(
        error,
        Error::Identity {
            file: "router.keys",
            ..
        }
    ));
    // Файл не перезаписан: личность роутера не теряется.
    assert_eq!(fs::read(&path).expect("файл есть"), b"not a router.keys");
}

#[test]
fn destination_identity_is_persistent_and_keeps_b32() {
    let dir = TempDir::new("destination-keys");
    let first = load_or_create_destination(dir.path()).expect("создаётся");
    let second = load_or_create_destination(dir.path()).expect("читается");
    assert_eq!(
        first.to_buffer().expect("сериализуется"),
        second.to_buffer().expect("сериализуется")
    );
    assert_eq!(
        first.public().ident_hash().to_base32(),
        second.public().ident_hash().to_base32(),
        "b32 destination'а должен переживать перезапуск"
    );
    assert_eq!(
        fs::read(dir.path().join(DESTINATION_KEYS))
            .expect("файл есть")
            .len(),
        first.to_buffer().expect("сериализуется").len()
    );
}

#[test]
fn corrupt_destination_identity_is_not_overwritten() {
    let dir = TempDir::new("destination-corrupt");
    let path = dir.path().join(DESTINATION_KEYS);
    fs::write(&path, b"not a destination.keys").expect("пишем битый файл");
    let error = load_or_create_destination(dir.path()).expect_err("разбор падает");
    assert!(matches!(
        error,
        Error::Identity {
            file: "destination.keys",
            ..
        }
    ));
    assert_eq!(
        fs::read(&path).expect("файл есть"),
        b"not a destination.keys"
    );
}

#[test]
fn identity_errors_name_the_file() {
    let error = keys::Error::Identity {
        file: "destination.keys",
        error: uu_i2p::I2PError::Unsupported("test"),
    };
    assert!(
        error
            .to_string()
            .starts_with("keys: destination.keys: unsupported"),
        "{error}"
    );
}

#[cfg(unix)]
#[test]
fn secrets_are_created_with_0600() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new("mode");
    load_or_create_ntcp2(dir.path()).expect("создаётся");
    load_or_create_ssu2(dir.path()).expect("создаётся");
    load_or_create_router(dir.path()).expect("создаётся");
    load_or_create_destination(dir.path()).expect("создаётся");
    for name in ["ntcp2.keys", "ssu2.keys", ROUTER_KEYS, DESTINATION_KEYS] {
        let mode = fs::metadata(dir.path().join(name))
            .expect("файл есть")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{name} должен быть 0600");
    }
}

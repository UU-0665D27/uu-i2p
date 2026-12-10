//! Тесты оркестрации reseed'а (`src/reseed.rs`) на подделках.
//!
//! Сеть не используется: [`ReseedSource`] и [`ReseedTarget`] —
//! подставные, а локальный `.zip` пишется во временный файл. Проверяются
//! пороги `NetDb::Start`, подсчёт добавленных RI, «Mammoth's shit» и
//! загрузка сертификатов.

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use uu_i2p::reseed::{
    self, NETDB_MIN_FLOODFILLS, RESEED_OUTDATED_TIMEOUT, ReseedCertificates, ReseedError,
    ReseedFuture, ReseedOptions, ReseedSource, ReseedTarget, process_su3, process_zip,
};
use uu_i2p::reseed_zip::{ZIP_LOCAL_HEADER_SIGNATURE, ZipStop};
use uu_i2p::router::Clock;
use uu_i2p::su3::{SU3_CONTENT_TYPE_RESEED, SU3_FILE_TYPE_ZIP, SU3_MAGIC, SU3_SIGNATURE_TYPE};

/// Сертификат с CN `reseed.test` и тем же RSA-модулем, что в
/// `tests/su3.rs`.
const TEST_CERT: &[u8] = b"-----BEGIN CERTIFICATE-----
MIICAzCCAWygAwIBAgIUWQ//bLUy2njMY6HHjOwk2iufVTYwDQYJKoZIhvcNAQEL
BQAwIzEUMBIGA1UEAwwLcmVzZWVkLnRlc3QxCzAJBgNVBAoMAnV1MCAXDTI2MTIx
MDA5NTU0NVoYDzIxMjYxMTE2MDk1NTQ1WjAjMRQwEgYDVQQDDAtyZXNlZWQudGVz
dDELMAkGA1UECgwCdXUwgZ8wDQYJKoZIhvcNAQEBBQADgY0AMIGJAoGBALT+FgJr
vM0wFCOiG/P+CAeH9cVPHuQXtbSbBlKdjsqQqvU0DX8vL2z2xGy+Q/B9SP/FNvEL
9buXmUlNT4ZDwRFncDA4n22AkvspSGr9mbPI6U19/ac2nrUh5DZfnxueLiyMkcOq
VyEhutyr7crV8wLbX9Ow15L0D3YLDN441tlHAgMBAAGjMjAwMB0GA1UdDgQWBBTo
2Kvf8A0OfF5f7vDs1tb9yDyDOzAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEB
CwUAA4GBAES6H8iXPxaYI1hcSUlpnsZkJYN+6Gt0cSVJnczBT0AsdJ00ZPIgvRLl
lpkyJINjlL1tIGLmCzc6NCX9AGDWpAXTqolrM0KLUiiqOkYwztCJJEPE1FAg+vP/
TsS/uEZmu7sD+j+a3FJExz/G7aq74BXabgMkwg68C2oXv/rNKx1A
-----END CERTIFICATE-----
";

const TEST_RSA_N: &str = "b4fe16026bbccd301423a21bf3fe080787f5c54f1ee417b5b49b06529d8eca90aaf5340d7f2f2f6cf6c46cbe43f07d48ffc536f10bf5bb9799494d4f8643c111677030389f6d8092fb29486afd99b3c8e94d7dfda7369eb521e4365f9f1b9e2e2c8c91c3aa572121badcabedcad5f302db5fd3b0d792f40f760b0cde38d6d947";

/// Источник, отдающий заранее заданные байты.
struct FakeSource {
    data: Vec<u8>,
}

impl ReseedSource for FakeSource {
    fn fetch<'a>(&'a self, _url: &'a str, _follow_redirect: bool) -> ReseedFuture<'a> {
        let data = self.data.clone();
        Box::pin(async move { Ok(data) })
    }
}

/// Приёмник, который считает вставки и умеет «устареть».
struct FakeTarget {
    /// Timestamp, который получит каждый добавленный RI.
    timestamp: u64,
    /// Timestamp'ы уже лежащих RI.
    existing: Vec<u64>,
    added: usize,
    clears: usize,
}

impl FakeTarget {
    fn accepting(timestamp: u64) -> Self {
        Self {
            timestamp,
            existing: Vec::new(),
            added: 0,
            clears: 0,
        }
    }
}

impl ReseedTarget for FakeTarget {
    fn add_router_info(&mut self, bytes: &[u8], _now_ms: u64) -> bool {
        if bytes.is_empty() {
            return false;
        }
        self.added += 1;
        true
    }

    fn router_timestamps(&self) -> Vec<u64> {
        let mut all = self.existing.clone();
        all.extend(std::iter::repeat_n(self.timestamp, self.added));
        all
    }

    fn floodfill_count(&self) -> usize {
        0
    }

    fn clear_router_infos(&mut self) {
        self.clears += 1;
        self.existing.clear();
        self.added = 0;
    }
}

/// Часы с фиксированным временем.
struct FixedClock(u64);

impl Clock for FixedClock {
    fn now_ms(&self) -> u64 {
        self.0
    }
}

fn local_entry(name: &[u8], data: &[u8]) -> Vec<u8> {
    let size = u32::try_from(data.len()).expect("короче u32");
    let mut buf = Vec::new();
    buf.extend_from_slice(&ZIP_LOCAL_HEADER_SIGNATURE.to_le_bytes());
    buf.extend_from_slice(&20u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&0u32.to_le_bytes());
    buf.extend_from_slice(&size.to_le_bytes());
    buf.extend_from_slice(&size.to_le_bytes());
    buf.extend_from_slice(
        &u16::try_from(name.len())
            .expect("имя короче u16")
            .to_le_bytes(),
    );
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(name);
    buf.extend_from_slice(data);
    buf
}

fn su3_with(content: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    buf.extend_from_slice(SU3_MAGIC);
    buf.push(0);
    buf.push(0);
    buf.extend_from_slice(&SU3_SIGNATURE_TYPE.as_u16().to_be_bytes());
    buf.extend_from_slice(&0u16.to_be_bytes());
    buf.push(0);
    buf.push(3);
    buf.push(0);
    buf.push(8);
    buf.extend_from_slice(
        &u64::try_from(content.len())
            .expect("короче u64")
            .to_be_bytes(),
    );
    buf.push(0);
    buf.push(SU3_FILE_TYPE_ZIP);
    buf.push(0);
    buf.push(SU3_CONTENT_TYPE_RESEED);
    buf.extend_from_slice(&[0u8; 12]);
    buf.extend_from_slice(b"0.1");
    buf.extend_from_slice(b"reseed.t");
    buf.extend_from_slice(content);
    buf
}

#[test]
fn threshold_matches_netdb_start() {
    let options = ReseedOptions {
        threshold: 25,
        ..ReseedOptions::default()
    };
    assert!(reseed::needs_reseed(&options, 24, 10, true));
    assert!(!reseed::needs_reseed(
        &options,
        25,
        NETDB_MIN_FLOODFILLS,
        true
    ));
    assert!(reseed::needs_reseed(
        &options,
        25,
        NETDB_MIN_FLOODFILLS - 1,
        true
    ));
    assert!(reseed::needs_reseed(&options, 100, 100, false));
}

#[test]
fn process_zip_adds_router_infos() {
    let mut buf = local_entry(b"a.dat", b"A");
    buf.extend_from_slice(&local_entry(b"b.dat", b"B"));
    let len = u64::try_from(buf.len()).expect("короче u64");
    let mut target = FakeTarget::accepting(1000);
    let report = process_zip(&buf, len, &mut target, 1000);
    assert_eq!(report.added, 2);
    assert_eq!(report.files, 2);
    assert!(!report.cleared);
    assert_eq!(report.zip_stop, Some(ZipStop::EndOfContent));
    assert_eq!(target.added, 2);
}

#[test]
fn process_zip_clears_netdb_when_most_are_outdated() {
    let buf = local_entry(b"old.dat", b"old");
    let len = u64::try_from(buf.len()).expect("короче u64");
    let outline = u64::try_from(RESEED_OUTDATED_TIMEOUT.as_millis()).expect("мс");
    let now = 10 * outline;
    // Добавленный RI сам по себе устарел: 1 > 1/2 → очистка.
    let mut target = FakeTarget::accepting(now - outline - 1);
    let report = process_zip(&buf, len, &mut target, now);
    assert!(report.cleared);
    assert_eq!(report.added, 0);
    assert_eq!(target.clears, 1);
    assert_eq!(target.added, 0);
}

#[test]
fn process_su3_respects_verify_flag() {
    let zip = local_entry(b"r.dat", b"ri");
    let data = su3_with(&zip);
    let mut target = FakeTarget::accepting(1000);
    let report = process_su3(&data, false, &ReseedCertificates::new(), &mut target, 1000);
    assert_eq!(report.added, 1);

    let mut target = FakeTarget::accepting(1000);
    let report = process_su3(&data, true, &ReseedCertificates::new(), &mut target, 1000);
    assert_eq!(report.added, 0, "без сертификата подпись не проходит");
    assert_eq!(target.added, 0);
}

#[test]
fn parse_certificate_extracts_issuer_and_modulus() {
    let certificate = reseed::parse_certificate_pem(TEST_CERT).expect("сертификат разобран");
    assert_eq!(certificate.signer_id, "reseed.test");
    assert_eq!(certificate.modulus.len(), reseed::RESEED_RSA_MODULUS_LEN);
    let expected = hex_to_bytes(TEST_RSA_N);
    assert_eq!(
        &certificate.modulus[reseed::RESEED_RSA_MODULUS_LEN - expected.len()..],
        &expected[..]
    );
    assert!(
        certificate.modulus[..reseed::RESEED_RSA_MODULUS_LEN - expected.len()]
            .iter()
            .all(|&byte| byte == 0)
    );
}

#[test]
fn parse_certificate_rejects_garbage() {
    assert!(matches!(
        reseed::parse_certificate_pem(b"not a pem"),
        Err(reseed::CertificateError::Pem)
    ));
    assert!(matches!(
        reseed::parse_certificate_pem(
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        ),
        Err(reseed::CertificateError::Pem | reseed::CertificateError::X509)
    ));
}

#[test]
fn should_clear_netdb_uses_strict_majority() {
    assert!(!reseed::should_clear_netdb(0, 1));
    assert!(reseed::should_clear_netdb(1, 1));
    assert!(!reseed::should_clear_netdb(1, 2));
    assert!(reseed::should_clear_netdb(2, 2));
    assert!(!reseed::should_clear_netdb(5, 10));
    assert!(reseed::should_clear_netdb(6, 10));
}

#[tokio::test]
async fn bootstrap_reads_local_zipfile() {
    let path = temp_path("zipfile");
    let mut zip = local_entry(b"r.dat", b"ri");
    zip.extend_from_slice(&local_entry(b"s.dat", b"ri2"));
    std::fs::write(&path, &zip).expect("zip записан");
    let options = ReseedOptions {
        zipfile: path.to_string_lossy().into_owned(),
        ..ReseedOptions::default()
    };
    let mut target = FakeTarget::accepting(1000);
    let report = reseed::bootstrap(
        &options,
        &ReseedCertificates::new(),
        &FakeSource { data: Vec::new() },
        &mut target,
        &FixedClock(1000),
    )
    .await;
    std::fs::remove_file(&path).expect("zip удалён");
    assert_eq!(report.added, 2);
    assert_eq!(report.zip_stop, Some(ZipStop::EndOfContent));
}

#[tokio::test]
async fn bootstrap_without_sources_is_noop() {
    let options = ReseedOptions {
        urls: Vec::new(),
        ..ReseedOptions::default()
    };
    let mut target = FakeTarget::accepting(1000);
    let report = reseed::bootstrap(
        &options,
        &ReseedCertificates::new(),
        &FakeSource { data: Vec::new() },
        &mut target,
        &FixedClock(1000),
    )
    .await;
    assert_eq!(report.added, 0);
}

#[test]
fn io_errors_are_reseed_errors() {
    let error: ReseedError = std::io::Error::other("ой").into();
    assert!(matches!(error, ReseedError::Io(_)));
    assert!(reseed::read_reseed_file("/nonexistent/uu-i2p-reseed").is_err());
}

fn temp_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("время")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "uu-i2p-reseed-{}-{nanos}-{tag}.zip",
        std::process::id()
    ))
}

fn hex_to_bytes(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = std::str::from_utf8(pair).expect("hex");
            u8::from_str_radix(text, 16).expect("hex")
        })
        .collect()
}

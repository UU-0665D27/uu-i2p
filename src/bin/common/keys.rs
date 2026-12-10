//! Ключевые файлы i2pd в `datadir`.
//!
//! Раскладка повторяет `libi2pd/RouterContext.h:31-90` и
//! `RouterContext::Load`/`NewNTCP2Keys`/`NewSSU2Keys`:
//!
//! | файл          | размер | поля                                                   |
//! |---------------|--------|--------------------------------------------------------|
//! | `router.keys` | 455    | identity (391) + crypto private (32) + signing private (32) |
//! | `ntcp2.keys`  | 80     | static public (32), static private (32), `iv` (16)     |
//! | `ssu2.keys`   | 96     | static public (32), static private (32), `intro` (32)  |
//!
//! `router.keys` — это формат [`uu_i2p::I2PPrivateKeys`] (тот же, что у
//! `.dat` destination'ов), поэтому отдельный парсер не нужен.
//!
//! ## Поведение при битом файле
//!
//! `ntcp2.keys`/`ssu2.keys` неверной длины i2pd молча игнорирует и
//! создаёт новые — здесь так же, только с `warn!`. `router.keys` —
//! идентичность роутера: при ошибке разбора запуск падает, чтобы не
//! затереть личность новым b32.
//!
//! ## Раздельные статические ключи
//!
//! Сейчас `uu_i2p::RouterConfig` хранит один static-ключ на NTCP2 и
//! SSU2 (так `Ssu2Local::from_router_config` и `Ntcp2Local::from_config`
//! берут его из `ntcp2_static`). В i2pd ключи раздельные
//! (`SSU2PrivateKeys.staticPrivateKey`), поэтому при чтении чужого
//! `datadir` ключи могут отличаться: используется ключ из `ntcp2.keys`,
//! а расхождение логируется. `// TODO(keys): раздельные static-ключи
//! SSU2/NTCP2 в RouterConfig.`

use std::{
    fmt,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::Path,
};

use uu_i2p::{I2PError, I2PPrivateKeys, I2PX25519Keys};

/// Имя файла идентичности роутера.
pub const ROUTER_KEYS: &str = "router.keys";
/// Имя файла static-ключа и IV NTCP2.
pub const NTCP2_KEYS: &str = "ntcp2.keys";
/// Имя файла static-ключа и intro-ключа SSU2.
pub const SSU2_KEYS: &str = "ssu2.keys";

/// Длина `ntcp2.keys` (`sizeof(NTCP2PrivateKeys)`).
pub const NTCP2_KEYS_LEN: usize = 80;
/// Длина `ssu2.keys` (`sizeof(SSU2PrivateKeys)`).
pub const SSU2_KEYS_LEN: usize = 96;

/// Ошибка чтения/создания ключей.
#[derive(Debug)]
pub enum Error {
    /// Ошибка файловой системы.
    Io(io::Error),
    /// Файл есть, но его длина не та.
    Length {
        /// Имя файла.
        file: &'static str,
        /// Ожидаемая длина.
        expected: usize,
        /// Фактическая длина.
        got: usize,
    },
    /// `router.keys` не разобрался.
    Keys(I2PError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "keys: {error}"),
            Self::Length {
                file,
                expected,
                got,
            } => write!(f, "keys: {file}: ожидалось {expected} байт, получено {got}"),
            Self::Keys(error) => write!(f, "keys: router.keys: {error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Keys(error) => Some(error),
            Self::Length { .. } => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<I2PError> for Error {
    fn from(error: I2PError) -> Self {
        Self::Keys(error)
    }
}

/// `ntcp2.keys`: static-пара и IV.
#[derive(Clone, PartialEq, Eq)]
pub struct Ntcp2Keys {
    public: [u8; 32],
    private: [u8; 32],
    iv: [u8; 16],
}

impl fmt::Debug for Ntcp2Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ntcp2Keys")
            .field("public", &self.public)
            .field("private", &"[redacted]")
            .field("iv", &self.iv)
            .finish()
    }
}

impl Ntcp2Keys {
    /// Генерирует новую пару и случайный IV (i2pd `NewNTCP2Keys`).
    #[must_use]
    pub fn generate() -> Self {
        let keys = I2PX25519Keys::generate();
        Self {
            public: *keys.public_key(),
            private: keys.private_key(),
            iv: rand::random(),
        }
    }

    /// Разбирает файл.
    ///
    /// # Errors
    ///
    /// [`Error::Length`], если длина не [`NTCP2_KEYS_LEN`]: i2pd читает
    /// только файл ровно такого размера.
    pub fn parse(buf: &[u8]) -> Result<Self, Error> {
        if buf.len() != NTCP2_KEYS_LEN {
            return Err(Error::Length {
                file: NTCP2_KEYS,
                expected: NTCP2_KEYS_LEN,
                got: buf.len(),
            });
        }
        let mut public = [0u8; 32];
        let mut private = [0u8; 32];
        let mut iv = [0u8; 16];
        public.copy_from_slice(&buf[..32]);
        private.copy_from_slice(&buf[32..64]);
        iv.copy_from_slice(&buf[64..]);
        Ok(Self {
            public,
            private,
            iv,
        })
    }

    /// Сериализует в раскладку `ntcp2.keys`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; NTCP2_KEYS_LEN] {
        let mut out = [0u8; NTCP2_KEYS_LEN];
        out[..32].copy_from_slice(&self.public);
        out[32..64].copy_from_slice(&self.private);
        out[64..].copy_from_slice(&self.iv);
        out
    }

    /// Публичный static-ключ (`s=`).
    #[must_use]
    pub const fn public(&self) -> &[u8; 32] {
        &self.public
    }

    /// Приватный static-ключ.
    #[must_use]
    pub const fn private(&self) -> &[u8; 32] {
        &self.private
    }

    /// IV для обфускации `SessionRequest`.
    #[must_use]
    pub const fn iv(&self) -> [u8; 16] {
        self.iv
    }
}

/// `ssu2.keys`: static-пара и intro-ключ.
#[derive(Clone, PartialEq, Eq)]
pub struct Ssu2Keys {
    public: [u8; 32],
    private: [u8; 32],
    intro: [u8; 32],
}

impl fmt::Debug for Ssu2Keys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssu2Keys")
            .field("public", &self.public)
            .field("private", &"[redacted]")
            .field("intro", &self.intro)
            .finish()
    }
}

impl Ssu2Keys {
    /// Генерирует новую пару и случайный intro-ключ (i2pd `NewSSU2Keys`).
    #[must_use]
    pub fn generate() -> Self {
        let keys = I2PX25519Keys::generate();
        Self {
            public: *keys.public_key(),
            private: keys.private_key(),
            intro: rand::random(),
        }
    }

    /// Разбирает файл.
    ///
    /// # Errors
    ///
    /// [`Error::Length`], если длина не [`SSU2_KEYS_LEN`].
    pub fn parse(buf: &[u8]) -> Result<Self, Error> {
        if buf.len() != SSU2_KEYS_LEN {
            return Err(Error::Length {
                file: SSU2_KEYS,
                expected: SSU2_KEYS_LEN,
                got: buf.len(),
            });
        }
        let mut public = [0u8; 32];
        let mut private = [0u8; 32];
        let mut intro = [0u8; 32];
        public.copy_from_slice(&buf[..32]);
        private.copy_from_slice(&buf[32..64]);
        intro.copy_from_slice(&buf[64..]);
        Ok(Self {
            public,
            private,
            intro,
        })
    }

    /// Сериализует в раскладку `ssu2.keys`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SSU2_KEYS_LEN] {
        let mut out = [0u8; SSU2_KEYS_LEN];
        out[..32].copy_from_slice(&self.public);
        out[32..64].copy_from_slice(&self.private);
        out[64..].copy_from_slice(&self.intro);
        out
    }

    /// Публичный static-ключ (`s=`).
    #[must_use]
    pub const fn public(&self) -> &[u8; 32] {
        &self.public
    }

    /// Intro-ключ (`i=`).
    #[must_use]
    pub const fn intro(&self) -> [u8; 32] {
        self.intro
    }
}

/// Читает `router.keys` или создаёт новую идентичность.
///
/// # Errors
///
/// [`Error::Io`] — файл есть, но не читается/не пишется;
/// [`Error::Keys`] — `router.keys` не разобрался (личность не
/// перезаписываем).
pub fn load_or_create_router(datadir: &Path) -> Result<I2PPrivateKeys, Error> {
    let path = datadir.join(ROUTER_KEYS);
    match fs::read(&path) {
        Ok(buf) => Ok(I2PPrivateKeys::from_buffer(&buf)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let keys = I2PPrivateKeys::generate_default()?;
            write_private(&path, &keys.to_buffer()?)?;
            Ok(keys)
        }
        Err(error) => Err(Error::Io(error)),
    }
}

/// Читает `ntcp2.keys` или создаёт новый (битый файл — как i2pd,
/// заменяется новым).
///
/// # Errors
///
/// [`Error::Io`] — файл не читается/не пишется.
pub fn load_or_create_ntcp2(datadir: &Path) -> Result<Ntcp2Keys, Error> {
    let path = datadir.join(NTCP2_KEYS);
    match fs::read(&path) {
        Ok(buf) => match Ntcp2Keys::parse(&buf) {
            Ok(keys) => Ok(keys),
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "keys: ntcp2.keys повреждён, создаю новый (как i2pd)"
                );
                let keys = Ntcp2Keys::generate();
                write_private(&path, &keys.to_bytes())?;
                Ok(keys)
            }
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let keys = Ntcp2Keys::generate();
            write_private(&path, &keys.to_bytes())?;
            Ok(keys)
        }
        Err(error) => Err(Error::Io(error)),
    }
}

/// Читает `ssu2.keys` или создаёт новый (битый файл — как i2pd,
/// заменяется новым).
///
/// # Errors
///
/// [`Error::Io`] — файл не читается/не пишется.
pub fn load_or_create_ssu2(datadir: &Path) -> Result<Ssu2Keys, Error> {
    let path = datadir.join(SSU2_KEYS);
    match fs::read(&path) {
        Ok(buf) => match Ssu2Keys::parse(&buf) {
            Ok(keys) => Ok(keys),
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "keys: ssu2.keys повреждён, создаю новый (как i2pd)"
                );
                let keys = Ssu2Keys::generate();
                write_private(&path, &keys.to_bytes())?;
                Ok(keys)
            }
        },
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let keys = Ssu2Keys::generate();
            write_private(&path, &keys.to_bytes())?;
            Ok(keys)
        }
        Err(error) => Err(Error::Io(error)),
    }
}

/// Пишет секрет с правами `0600` (`i2p::fs::CreatePrivateFile`).
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)
}

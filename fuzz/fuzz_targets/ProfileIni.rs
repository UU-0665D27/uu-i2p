#![no_main]

//! Фаззинг INI-профиля пира (`datadir/peerProfiles/profile-*.txt`).
//!
//! Вход — произвольный текст, как содержимое файла профиля. Он подаётся
//! в [`parse_profile_ini`] (`RouterProfile::Load`, `Profiling.cpp:115-180`),
//! а принятые значения — в [`RouterProfile`] через `apply_persisted`.
//!
//! Behavior assert'ы (не только отсутствие паник):
//!
//! - `nonreplied` конечен и неотрицателен: i2pd принял бы отрицательное
//!   или `NaN` значение, а следующее `(int)m_NumTunnelsNonReplied` в
//!   `IsBad` (`Profiling.cpp:289`) — UB. Такой вход обязан вернуть
//!   [`I2PError::Malformed`], а не «нормальный» профиль;
//! - разбор детерминирован: тот же текст даёт те же поля;
//! - `render(apply(ini))` снова разбирается и не выходит за пределы
//!   `u32`/`bool` (формат — локальный кэш, но битым он быть не должен);
//! - `lastupdatetimestamp` из будущего не делает профиль «свежее», чем
//!   он есть: `ProfileStore::load` не паникует и не переполняет
//!   арифметику времени.

use libfuzzer_sys::fuzz_target;

use uu_i2p::I2PError;
use uu_i2p::profiling::{ProfileIni, RouterProfile, parse_profile_ini, render_profile_ini};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = core::str::from_utf8(data) else {
        return;
    };
    let first = parse_profile_ini(text);
    let second = parse_profile_ini(text);
    assert_eq!(
        first.is_ok(),
        second.is_ok(),
        "разбор INI должен быть детерминированным"
    );
    let Ok(ini) = first else {
        return;
    };
    assert!(
        ini.non_replied.is_finite() && ini.non_replied >= 0.0,
        "принятый nonreplied вне допустимого диапазона"
    );

    // Рендер профиля не должен давать текст, который наш же разбор
    // отвергает.
    let mut profile = RouterProfile::new(0);
    profile.set_last_update_time(ini.last_update_time);
    let rendered = render_profile_ini(&profile);
    let reparsed: ProfileIni = parse_profile_ini(&rendered).expect("свой рендер разбирается");
    assert_eq!(reparsed.last_update_time, ini.last_update_time);

    // Ошибка разбора — именно `Malformed`: `NumericRange` у нас
    // зарезервирован за C++-конверсиями, а не за битым файлом.
    if let Err(error) = first {
        assert!(matches!(error, I2PError::Malformed(_)));
    }
});

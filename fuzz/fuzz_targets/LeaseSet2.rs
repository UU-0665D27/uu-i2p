#![no_main]

use libfuzzer_sys::fuzz_target;
use uu_i2p::LeaseSet2;

fuzz_target!(|data: &[u8]| {
    // Разбор `LeaseSet2` (type 3) из произвольных байт. Паники,
    // выходы за границы и бесконечные циклы здесь — баги парсера.
    let Ok(lease_set) = LeaseSet2::from_buffer(data) else {
        return;
    };

    // Успешный разбор не должен падать при повторной сериализации и
    // разборе результата: проверяем, что `to_buffer`/`from_buffer`
    // согласованы.
    if let Ok(bytes) = lease_set.to_buffer() {
        let _ = LeaseSet2::from_buffer(&bytes);
    }

    // Проверка подписи над исходными байтами тоже не должна паниковать:
    // сюда попадают любые типы ключей/подписей из identity.
    let _ = lease_set.verify(data);
});

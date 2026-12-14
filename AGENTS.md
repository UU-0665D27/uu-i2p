# AGENTS.md

Rust-переписывание i2pd: SSU2, NTCP2, netDb/LSDB, флудфилл-ядро.
Эталон поведения — C++-исходники i2pd в `/home/u_uu/Documents/o/code/c/I2PD/`; при сомнениях
сверяться с ним и ссылаться на `File.cpp:line` в комментариях. Ветка — `gpt`.

`src/lib.rs` — библиотека, `src/main.rs` — только инициализация tracing.
Запускаемые демо лежат в `examples/`.

## Команды

```sh
cargo fmt									   # форматирует весь проект
cargo test                                     # всё
cargo test --test router -- database_store     # один файл / фильтр
cargo clippy --all-targets                     # линты в Cargo.toml, см. ниже
```

- Форматирование — просто `cargo fmt`: он приводит к общему виду весь проект.
  Нельзя `cargo fmt -- <file>`: путь уходит в rustfmt как аргумент, и cargo
  всё равно форматирует всё дерево. Проверка — `cargo fmt --check`; точечно —
  `rustfmt --edition 2024 <файлы>`.
- `all`/`pedantic`/`nursery`/`perf` = `deny` в `Cargo.toml` и действуют на
  тесты и примеры тоже. Чинить код, а не глушить линты общим `#[allow]`.
- `tests/timestamp.rs::adjust_time_offset_is_cumulative` изредка падает при
  параллельном прогоне (общий глобальный офсет) — перезапускать файл отдельно.
- Такие же редкие падения только под параллельной нагрузкой (loopback-
  рукопожатие не успевает в таймаут) — перезапускать файл отдельно:
  `tests/ntcp2_pool.rs::{pool_connect_send_recv,pool_resends_router_info,pool_close_sends_termination_and_emits_disconnected}`,
  `tests/ntcp2.rs::tokio_bob_sends_router_info_in_first_frame`,
  `tests/lsdb.rs::{insert_lease_set2_and_get,expire_removes_before_formal_deadline}`.

## Тестирование через фаззинг

Цели лежат в `fuzz/fuzz_targets/` (сейчас `LeaseSet2`), запуск — ровно так:

```sh
cargo fuzz r LeaseSet2 -- -use_value_profile=1 -shrink=1 -max_len=150000 \
    -verbosity=0 -max_total_time=90 -print_final_stats=1
```

- Падения складываются в `fuzz/artifacts/LeaseSet2/` (каталог в
  `.gitignore`); после прогона он должен быть пуст. Найденный вход —
  воспроизводить `cargo fuzz run LeaseSet2 fuzz/artifacts/LeaseSet2/<файл>`,
  чинить код, затем повторять прогон.
- `fuzz/corpus/` тоже в `.gitignore`; накопленный корпус между прогонами
  не чистить.
- `stat::new_units_added` в `-print_final_stats=1` показывает, что новые
  пути достигаются; `peak_rss_mb` — верхняя граница памяти.

## Требования к тестируемости

- Код обязан легко тестироваться **тремя** способами: обычные тесты
  (`tests/<модуль>.rs`), интеграционные тесты и фаззинг. Если новое
  поведение не накрывается хотя бы одним из них — это повод переделать
  границы/швы, а не отказываться от теста.
- Для ABI/поведения протокола (парсеры, крипто, state machine, форматы
  сообщений) пишем отдельную фаззинг-цель. Код не должен быть перемешан:
  разбор, проверка и принятие решений — в чистых функциях/структурах без
  I/O, времени и глобального состояния. Вход libfuzzer'а должен подаваться
  в них напрямую, а сокеты/часы/рандом/сеть — подменяться mock'ами.
- Код должен быть **податливым к изменениям**: швы и трейты делаем так,
  чтобы mock-объект можно было целиком заполнить из входных данных
  libfuzzer'а (сообщения, тайминги, ключи, ответы сети) без правок самого
  фаззера. Если для нового сценария нужно переписать фаззер — это дефект
  архитектуры.
- Наш Rust — «зеркало» i2pd: фаззинг по нашему коду должен позволять
  находить баги в C++ i2pd, не запуская C++. Поэтому поведение повторяем
  один в один (см. правило ниже), а не «упрощаем»; расхождение в нашем
  коде маскирует баг i2pd.
- В фаззинг-целях пишем **behavior assert'ы** — инварианты, которые
  обязаны выполняться на любом входе, а не только отсутствие паник.
  Пример из другой области: заранее описать, какие данные подать и какие
  операции выполнить, чтобы получить bypass авторизации, и проверять, что
  этого не происходит. У нас так же: например, повторный session tag не
  должен расшифровываться; `DatabaseStore` с чужим store type не должен
  попадать в LSDB; после `CLOSE` поток не должен принимать `Data`.
  Без таких assert'ов фаззинг ищет только падения.
- **Числовые конверсии — отдельная ошибка.** Там, где C++-код i2pd
  неявно усекает число, меняет знак или кладёт значение вне диапазона
  целевого типа (`uint16_t mtu = GetMTU()` с `int`, `uint8_t count`,
  `htobe32(uint64_t)`, отрицательный `size_t`, `int` → unsigned), Rust не
  должен молча насыщать или оборачивать (`as`, `unwrap_or(u32::MAX)`,
  `saturating_*`). Заводим вариант [`I2PError::NumericRange`] и
  возвращаем его из функции, которая выполняет конверсию. Ошибку
  **поднимаем наверх** до вызывающего/фаззера, а не глушим внутри
  библиотеки: вход, который её вызывает, — это вход, на котором i2pd
  попадает в UB/усечение. Фаззинг-цель обязана считать такой результат
  находкой (assert), а не «ожидаемым отказом парсера».
- У `NumericRange` есть стабильная числовая метка места конверсии
  (`numeric::NumericRangeTag`, реестр `numeric::tags::ALL`). Новое место
  конверсии = новая константа в конец реестра; старые `id` не меняются и
  не переиспользуются. Метка нужна ровно для кода, который ошибку
  намеренно игнорирует (`if let Ok(..)`, `let Ok(x) = .. else`): цель
  пускает только известные метки, а `NumericRange` с чужой меткой —
  новая находка, и её нельзя терять.
- Встретил структуру данных без фаззинг-цели — сразу создай её:
  `cargo fuzz add <имя>`, реализуй цель в `fuzz/fuzz_targets/<имя>.rs` и
  прогони по команде из секции выше. «Потом добавим» не принимается.
- Для **state machine** фаззинг-цель обязательна так же, как для структур
  данных: libfuzzer подаёт произвольную последовательность событий/переходов
  (тайминги, входные сообщения, повторы, неверный порядок, чужие id/ключи),
  а цель гоняет её через машину без I/O и проверяет инварианты, а не только
  отсутствие паник. Минимум: переходы вне таблицы не меняют состояние;
  инварианты (окно, id, таймеры, «после `CLOSE` нет `Data`») держатся после
  каждого шага; повтор события идемпотентен там, где так в i2pd. Один
  `RequestOutcome`/`NextStep`-подобный шаг — ещё не покрытие: нужен фаззер
  на всю последовательность.

## Конвенции

- Док-комментарии, module-docs, обычные комментарии и тела коммитов — по-русски;
  идентификаторы и публичный API — по-английски.
- Новое поведение: сначала трейт-шов для решения, затем дефолтная реализация,
  повторяющая i2pd; швы описывать в module-docs.
- **Отклоняться от поведения i2pd нельзя.** Сначала ищем, как это сделано в
  C++ (`File.cpp:line`), и повторяем один в один; «упростить», «сделать
  коротким путём», «добавить фолбэк» — запрещено.
- Нереализованное помечать `// TODO(имя): ...` (`floodfill`, `ban`,
  `suu2-pool-relay`). Найденные баги i2pd — в `notes/i2pd-bugs.md`, **даже
  мелкие и «незначительные»**: странная лояльность парсера, лишний/недостающий
  размерный чек, неверный порядок проверок, неиспользуемое поле, потерянный
  повтор пакета, расхождение логов с логикой. Записываем **все** найденные
  баги и странности, ничего не пропускаем и не откладываем «на потом»:
  `File.cpp:line`, в чём расхождение с ожидаемым и как проверяли
  (тест/сборка/живой стенд). Если сомневаешься, баг это или особенность —
  записывай как наблюдение. Разборы живых
  прогонов — в `notes/router-live-i2pd.md` и
  `notes/i2pd-live-interop.md`; за что i2pd/Java банят роутер —
  `notes/ban-reasons.md`.
- Тесты — только `tests/<модуль>.rs`; inline-модулей `#[cfg(test)]` в `src/`
  нет. Сетевые тесты строятся на подделках, см. `tests/router.rs`
  (`FakeTransport`, `FakeClock`, `TestPolicy`, `RecordingObserver`).
- Зависимости — pre-release RustCrypto (`chacha20` 0.10, `sha2` 0.11,
  `p256` 0.14, `rand` 0.10) и edition 2024 с let-chains. API брать из
  существующих модулей, а не из старых доков/примеров.
- Логи в стиле i2pd: `fn_name: message` + структурированные поля,
  `trace!`/`debug!`/`warn!`.

## Устройство

- `src/router.rs` — `Router`, склейка с транспортами, швы `TransportPool`,
  `RouterPolicy`, `Clock`, `RouterObserver`.
- `src/router_context.rs` — синхронное состояние: ключи, netDb, LSDB,
  garlic, обработка `DatabaseStore`/`DatabaseLookup`; плоскость данных
  destination'а (`DestinationData`, `send_to_destination`,
  `destination_ecies` — отдельный ECIES-ключ destination'а).
- `src/stream.rs` — streaming-протокол поверх `Data`: `Stream`
  (SYN/SYNACK, окно, ACK/NACK, повторы, CLOSE) и `StreamManager`
  (порты, accept, диспетчеризация по stream id); транспорт — снаружи.
- `src/ssu2_*.rs` — примитивы SSU2; `src/ssu2_pool.rs` — UDP-транспорт
  (один сокет + одна задача, синхронный `PoolState`).
- `src/ntcp2.rs` / `src/ntcp2_pool.rs` — рукопожатие/сессия NTCP2 и TCP-пул.
- `src/netdb.rs` — RouterInfo, `src/lsdb.rs` — LeaseSet'ы флудфилла,
  `src/transport_ban.rs` — общий бан-лист SSU2+NTCP2.

## Целевое API приложения (WANTS.txt)

В корне лежит `WANTS.txt` — эскиз публичного API, который хотим получить
поверх роутера. Это не «настоящий TCP», а потоковый (`I2P streaming`,
как `libi2pd/Streaming.cpp`) и датаграммный слой поверх I2P-destination'ов:
`Router` уже владеет транспортами, netDb, туннелями и публикацией
`LeaseSet2`, остаётся дать приложению сокет-подобный интерфейс.

```rust
let router = Router::new(...);

// Исходящее потоковое соединение по b32.
let session = router.tcp_stream("xxx.b32.i2p").await?;
println!("my b32: {}", session.b32());
let mut reader = session.reader();
let mut writer = session.writer();

// Слушатель внутри приложения: callback на входящее соединение.
let session = router
    .tcp_bind_inapp(port, |client| {
        println!("client b32: {}", client.b32());
        let client_session = client.session();
        let _reader = client_session.reader();
        let _writer = client_session.writer();
    })
    .await?;
println!("my b32: {}", session.b32());

// Слушатель «снаружи»: принятый I2P-поток форвардится в OS-сокет.
let session = router.tcp_bind_os("127.0.0.1", 4444).await?;
println!("my b32: {}", session.b32());

// Для UDP — те же три формы (X_stream / X_bind_inapp / X_bind_os).
```

- `tcp_stream` / `tcp_bind_inapp` / `tcp_bind_os` — имена по
  `WANTS.txt`; внутри это I2P streaming, а не `std::net::TcpStream`.
- `session.b32()` — собственный b32 destination этой сессии (у listener'а
  он же адрес, на который будут приходить соединения).
- `client.b32()` — b32 удалённой стороны; `client.session()` — тот же
  reader/writer, что и у исходящей сессии.
- `reader()`/`writer()` — раздельные половины; ориентир — tokio
  `AsyncRead`/`AsyncWrite` (или `OwnedReadHalf`/`OwnedWriteHalf`),
  с backpressure окна streaming-протокола.
- Три схемы трафика:
  - `tcp_bind_inapp`: `i2pd` биндит OS-порт, внешнее приложение
    (`ncat 127.0.0.1:3333`) шлёт данные, i2pd несёт их через I2P, наш
    роутер принимает поток и отдаёт в Rust-callback;
  - `tcp_bind_os`: то же, но наш роутер сам открывает TCP-соединение к
    OS-слушателю (`ncat -lvkp 4444`) и перекладывает байты
    I2P-поток ↔ сокет;
  - `tcp_stream`: мы инициируем поток к чужому b32.
- UDP-часть — «так же» по эскизу: исходящая отправка на b32 и bind с
  callback'ом/OS-сокетом; надо выбрать между repliable datagrams и raw
  datagrams.

Открытые вопросы (решать до кода, в `notes/todo` отдельной итерацией):

1. async: API async на tokio, как и весь роутер (решено); sync-обёрток
   не делаем.
2. `tcp_bind_inapp(port, ...)` — `port` это порт streaming-протокола
   (в I2P destination портов нет, они есть в streaming-слое);
   `tcp_bind_os(host, port)` — адрес OS-слушателя, а streaming-порт
   берётся из `port` (уточнить при реализации).
3. Хранение ключей destination'а: эфемерные на процесс или файл/конфиг
   с постоянным b32 (как `local_destination.rs`).
4. UDP: repliable (с identity отправителя) или raw (без ответа).
5. Разрешение имён: только b32, без addressbook/`hosts.txt`.

Новые модули (`streaming`, `datagram`/`udp`, `destination`-сокет) не
должны лезть в `ssu2_*`/`ntcp2_*`: транспорт уже за `Router`, а streaming
общается с ним через `Router`/`RouterContext` и швы.

## Живой стенд i2pd

Локальный i2pd: `~/.local/opt/i2pd-uu/run-ssu2.sh`, лог
`/tmp/opencode/i2pd-ssu2.log`; SSU2 `127.0.0.1:12345`, NTCP2 `:12346`,
HTTP-прокси `:4445`. В конфиге `reservedrange = false`, `nat = false`
(публикует `address4`, иначе у NTCP2-адреса нет `i` и исходящий NTCP2
невозможен) и `ssu2.version = 2`. После смены адресных опций удалить
`datadir/router.info`, иначе i2pd переиспользует старый RI.
Его RI — `~/.local/opt/i2pd-uu/datadir/router.info`.

Live-тесты помечены `#[ignore]` и читают `UU_I2P_LIVE_RI` (опционально
`UU_I2P_LIVE_SSU2=host:port`). Без переменной тест пишет `warn!` и просто
возвращается — «зелёный» прогон без стенда ничего не проверил:

```sh
UU_I2P_LIVE_RI=~/.local/opt/i2pd-uu/datadir/router.info \
UU_I2P_LIVE_SSU2=127.0.0.1:12345 RUST_LOG=debug \
cargo test --test live_i2pd_ssu2 -- --ignored --nocapture
```

Полное демо роутера (`--ntcp2`, `--accept` — дополнительные режимы):

```sh
RUST_LOG=uu_i2p=debug cargo run --example uu-i2p-router-i2pd -- \
    ~/.local/opt/i2pd-uu/datadir/router.info 127.0.0.1:12345 --secs 40
```

`./run_test_live_i2pd_ntcp2.sh` — то же для NTCP2 с RI `i2pd-debug.ri`
в корне репозитория.

## Сеть из нескольких i2pd (netns-лаборатория)

Одиночный стенд — не флудфилл и ничего не знает о других роутерах, так
что на нём не проверить публикацию RI/`LeaseSet2`, выбор флудфилла и
транзитные туннели. Для этого есть `./run_netns_lab.sh`: N i2pd в
отдельных network namespace (rootless, через `unshare -Urn`), veth+bridge
`10.66.0.0/24`, часть узлов — флудфиллы, опционально `tc netem` на
линках. Устройство, засев netDb в два этапа и разбор логов —
`notes/netns-lab.md`.

```sh
# 4 узла, 1-2 флудфиллы, по завершении стенд гаснет
./run_netns_lab.sh up --i2pd /home/u_uu/Documents/o/code/c/I2PD/i2pd_asan_ubsan_3.0.0-253-gbd9ad9fb
# оставить живым и цепляться нашим роутером
./run_netns_lab.sh up --keep --nodes 6 --floodfills 1,2,5 --delay-ms 20
./run_netns_lab.sh status
./run_netns_lab.sh down        # kill -9 по pid-файлам, не killall
```

Наш пример понимает `UU_I2P_LAB_IP` — адрес, на который биндятся сокеты
и который публикуется в RI; `--uu` в скрипте поднимает такой узел сам.

Loopback-interop работает только потому, что стенд ставит
`reservedrange = false`; с нашей стороны нужны
`RouterConfigBuilder::allow_reserved_advertise(true)` и loopback-адрес в своём
RI (i2pd рвёт `SessionConfirmed` при `Host mismatch`).

чтобы обновить оригинальный роутер нужно:
	1.перейти в /home/u_uu/Documents/o/code/c/I2PD
	2.запустить ./uu_build.sh (предупреждение:логов будет очень много, поэтому просто заглуши их.)
		приглушенная сборка пишет подобное:
		Everything up-to-date
		ar: создаётся libi2pd.a
		ar: создаётся libi2pdlang.a
		ar: создаётся libi2pdclient.a

		real	0m4,033s
		user	0m3,481s
		sys	0m6,867s
		ar: создаётся libi2pd.a
		ar: создаётся libi2pdlang.a
		ar: создаётся libi2pdclient.a
		
		real	0m4,048s
		user	0m4,770s
		sys	0m6,191s
	3.собираются 4 бинарника: обычная сборка (cpu), fast_debug, asan+ubsan и tsan
		git describe -> 3.0.0-253-gbd9ad9fb
		ls *3.0.0-253-gbd9ad9fb -> { i2pd_asan_ubsan_…, i2pd_cpu_…, i2pd_fast_debug_…, i2pd_tsan_… }
	4.бинарники лежат в самом /home/u_uu/Documents/o/code/c/I2PD/ — копировать никуда не нужно
	5.в /home/u_uu/.local/opt/i2pd-uu/run-ssu2.sh заменяешь переменную I2PD на новый путь бинарника
	6.убиваешь процесс i2pd, скрипт подчистит данные стенда и запустит новую версию
		pidof i2pd_asan_ubsan_3.0.0-253-gbd9ad9fb ->2593865
		kill -9 2593865
		нужно именно так потому что из-за killall i2pd_asan_ubsan_3.0.0-253-gbd9ad9fb i2pd зависает из-за asan и больше не реагирует.
		(фактически последняя полная пересборка ./uu_build.sh шла ~5 мин, а не 4 с:
		кэш ccache помогает только на повторных; версия в run-ssu2.sh уже 253)
## разработка i2pd
	текущее обсуждение разработки/исправления происходят в irc канале #dev на сервере irc.ilita.i2p
	лог канала — локальный файл вне репозитория: путь и правила доступа записаны
	в `.local/notes.md` (файл не в git-индексе и не должен туда попадать).
## разработка uu_i2p
	loop{
		1.1.смотрим код i2pd
			1.1.если нашли баг то пишем в notes/i2pd-bugs.md
			1.2.пишем в notes/todo новую выбранную функциональность
			1.2.1 пишем в notes/todo grep выражения чтобы с новой итерацией можно было сразу найти необходимые участки кода
		2.пишем код uu_i2p
		3.тестируем
			3.1.тестируем с cargo test --all-targets
				3.1.1.если в логе стенда есть падение/предупреждение стенда то пишем стактрейс и объяснение в notes/i2pd-bugs.md
			3.2.тестируем с cargo clippy --all-targets
			3.3.тестируем на стенде
		4.фаззим:
			4.1.запускаем фаззинг uu_i2p
			4.2.1.если нашли баг в uu_i2p тогда переходим к 2(исправляем)
		1.2 завершаем разработку при реализации всего роутера
	}
	

## Git

Коммиты GPG-подписанные (`commit.gpgsign=true`): `git commit -S -F -`.
Заголовок по-английски, тело по-русски.

не отправлять изменения в github!!!

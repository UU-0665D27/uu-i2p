# Текущая итерация: суточная выборка флудфиллов (`NetDb::Flood`)

## Статус

Реализовано (2026-10-21): `database_store_flood_targets[_at]`,
`NetDb::closest_floodfills_excluding`, тесты в `tests/router_context.rs`
и `tests/netdb.rs`.

## Что делаем

- `RouterContext::database_store_flood_targets` сейчас выбирает ближайшие
  флудфиллы к **сырому** ключу объекта. В i2pd `NetDb::Flood`
  (`NetDb.cpp:1127`) всегда ищет по `CreateRoutingKey(ident, nextDay)`
  (`IdentMetrics.cpp:20`), то есть по `SHA256(ident || YYYYMMDD)`. Это
  размазывает нагрузку между флудфиллами и переживает полночь.
- За `NETDB_NEXT_DAY_ROUTER_INFO_THRESHOLD` (45 минут) до полуночи для
  `RouterInfo` и за `NETDB_NEXT_DAY_LEASESET_THRESHOLD` (10 минут) для
  `LeaseSet` i2pd добавляет ещё до двух флудфиллов, ближайших к
  завтрашнему routing key (`NetDb.cpp:939-940`, `1144-1163`).
  Совпавшие с текущими тремя пропускаются.
- Итог: до 3 адресатов на текущий день + до 2 на следующий, без
  дублей, себя и сам ключ не выбираем.

## Тестируемый шов

`database_store_flood_targets_at(key, store_type, now_s)` — та же логика,
но с явным временем, чтобы тесты не зависели от момента запуска.
Публичная обёртка `database_store_flood_targets(key, store_type)` берёт
`timestamp::now_s()`.

## Grep-выражения для следующей итерации

```sh
grep -rn "database_store_flood_targets" src tests
grep -rn "create_routing_key" src tests
grep -rn "NETDB_NEXT_DAY" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.hpp
grep -n "void NetDb::Flood" -A60 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp
grep -n "CreateRoutingKey" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/IdentMetrics.cpp
grep -n "andNextDay" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp
```

## Остаётся на потом

- ~~Недостижимые RI~~ — сделано: `Reachability` + фильтрация в `NetDb`
  и `RouterContext`.
- ~~Суточная выборка exploratory-не-флудфиллов~~ — сделано:
  `NetDb::exploratory_non_floodfills` (см. итерацию 3 ниже).

---

# Итерация 2026-10-27: PoC для i2pd #2617 (streaming UAF)

## Статус

Сделано: `src/streaming.rs` (кодек `StreamingPacket`, обёртка I2NP
`Data`), `tests/streaming.rs`, `examples/uu-i2p-poc-i2pd-streaming-uaf.rs`.
Живой прогон подтвердил `heap-use-after-free` в `Stream::ProcessOptions`
(`Streaming.cpp:578`) — см. `notes/i2pd-bugs.md` §13. Баг закрыт
апстримом в `bbfd3485` (`SavePacket` обнуляет `packet->from`); PoC
перепроверен на `3.0.0-41-gbbfd3485` — UAF не воспроизводится,
отложенный CLOSE уходит в `Missing signature` + `Unexpected stream
status=5`.

## Что мешало дойти до NS (и как обошли)

- i2pd не публикует LeaseSet destination'а и не шлёт LeaseSet-lookup,
  пока в netDb мало роутеров. Рабочий порог — ~20: поднимаем 50
  соседей `examples/uu-i2p-router-i2pd`.
- Соседи не должны быть флудфиллами (`UU_I2P_FLOODFILL=0`): иначе
  `NetDb::GetClosestFloodfill` выбирает их, и lookup за нашим LS уходит
  к соседу (`Destination: ... was not found on 7 floodfills`), а не к PoC.
- i2pd присылает `DatabaseLookup` за LeaseSet **garlic'ом** с
  `reply_tunnel` и зашифрованным ответом, а exploratory-lookup'ы —
  прямым I2NP без туннеля. Обрабатывать нужно обе ветки.
- Static-ключ destination'а i2pd берётся из самого NS
  (`HandleResult::remote_static`), а не из `LeaseSet`'а: в LS лежит
  ключ другого криптотипа, и `encryption_public_key()` не 32 байта.
- ASan пишет в **stderr**: при `--log=file` его всё равно надо
  перенаправлять в файл (`i2pd ... 2>&1 | tee log`).

## Grep-выражения для следующей итерации

```sh
# наш кодек и PoC
grep -rn "StreamingPacket\|wrap_data_message" src tests examples
grep -rn "FLAG_CLOSE\|FLAG_SYNCHRONIZE" src examples

# эталон i2pd
grep -n "void Stream::SavePacket" -A5 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
grep -n "packet->from = nullptr" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
grep -n "void Stream::ProcessOptions" -A50 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
grep -n "void Stream::HandleNextPacket" -A200 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
grep -n "m_SavedPackets" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
grep -n "already exists" -B10 -A5 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Garlic.cpp
grep -n "INCOMING_SESSIONS_MINIMAL_INTERVAL" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Garlic.h
grep -n "ECIESX25519_RESTART_TIMEOUT" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/ECIESX25519AEADRatchetSession.cpp

# чем наполнять netDb стенда
UU_I2P_FLOODFILL=0 target/debug/examples/uu-i2p-router-i2pd ...
```

## Остаётся на потом

- Соседи по стенду набивают netDb только своими RI; для чистого
  воспроизведения стоит сделать один пример-«рой» (N роутеров в одном
  процессе) вместо 50 форков.
- Проверить, воспроизводится ли UAF без UBSan-сообщения (только ASan) на
  релизной сборке i2pd — сейчас стенд всегда asan+ubsan.

---

# Итерация 2026-10-27 (2): DeliveryStatus как подтверждение публикации RI

## Статус

Сделано: публикация своего `RouterInfo` теперь просит `DeliveryStatus`
(`reply_token`, `reply_instruction` = прямой ответ), а входящий
`DeliveryStatus` сверяется с токеном (`Router::handle_delivery_status`).
Неподтверждённая публикация уходит следующему флудфиллу по таймауту
1600 мс; после 15 адресатов список исключённых сбрасывается.
Живой прогон против i2pd-флудфилла: `публикация своего RouterInfo
подтверждена` (см. `notes/router-live-i2pd.md`).

Швы: `RouterPolicy::{ri_publish_confirmation_timeout,
ri_publish_reply_token}`; у `ri_publish_targets` появился аргумент
`excluded`. Тесты — `tests/router.rs` (`own_router_info_*`,
`unconfirmed_publish_is_resent_to_another_floodfill`,
`delivery_status_with_foreign_token_does_not_confirm_publish`,
`publish_excluded_list_is_cleared_after_max_attempts`).

## Grep-выражения для следующей итерации

```sh
# наш код
grep -rn "publish_reply_token\|publish_excluded\|publish_deadline_ms" src/router.rs
grep -rn "ri_publish_targets\|ri_publish_reply_token\|ri_publish_confirmation_timeout" src tests
grep -n "build_own_database_store_with_reply" -A20 src/router_context.rs

# эталон i2pd
grep -n "m_PublishReplyToken\|m_PublishExcluded" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp
grep -n "PostDeliveryStatusMessage" -A20 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp
grep -n "uint64_t RouterContext::Publish" -A70 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp
grep -n "ROUTER_INFO_CONFIRMATION_TIMEOUT\|ROUTER_INFO_MAX_PUBLISH_EXCLUDED_FLOODFILLS" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.h
grep -n "ROUTER_INFO_PUBLISH_INTERVAL_VARIANCE" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.h
```

## Остаётся

- ~~Разброс интервала публикации~~ (`ROUTER_INFO_PUBLISH_INTERVAL_VARIANCE`
  = 105 c) — сделано в итерации 4.
- `DeliveryStatus`, пришедший garlic-clove'ом внутри роутерного
  `Garlic` (не прямым I2NP), в `RouterContext::process_local_clove`
  только логируется; для непубликующего destination'а это пока не
  нужно, но шов `complete_sent_msg` там помечен.
- Пересылка `DatabaseLookup`, когда мы не флудфилл.
- Суточная выборка exploratory-не-флудфиллов — сделано в итерации 3.

---

# Итерация 2026-10-27 (3): exploratory-выборка (`m_ExploratorySelection`)

## Статус

Реализовано `NetDb::exploratory_non_floodfills[_at]` — порт
`NetDb::GetExploratoryNonFloodfill` (`NetDb.cpp:1362`).

- Кэш не-флудфиллов: до 500 записей
  (`NETDB_MAX_EXPLORATORY_SELECTION_SIZE`), пересборка раз в 82 с
  (`NETDB_EXPLORATORY_SELECTION_UPDATE_INTERVAL`, `NetDb.hpp:60-61`).
  Внутри интервала выборка не меняется, даже если netDb пополнился.
  Кэш — `Mutex` внутри `NetDb`, потому что ответ на `DatabaseLookup`
  идёт через `&self` (в i2pd поле `mutable`).
- Сортировка — по `CreateRoutingKey(target)` = `SHA256(target ||
  YYYYMMDD)`, а не по сырому `target`: адресаты «переезжают» раз в
  сутки, как объекты в netDb.
- В выборку не попадают флудфиллы и недостижимые RI; `excluded`
  отбрасывается на этапе сортировки.
- `RouterContext::exploratory_non_floodfills` теперь делегирует в netdb
  (раньше — линейный `closest_to`).

Тесты `tests/netdb.rs`: только достижимые не-флудфиллы, порядок по
суточному routing key, кэш до 82 с, `excluded` и лимит `n`.

Живой прогон на лабораторном i2pd-флудфилле (`/tmp/opencode/i2pd-lab`,
лог `expl-live.log`): i2pd раз в ~30-55 с делает
`NetDbReq: Exploring new 9 routers ...`, мы разбираем 9
`DatabaseLookup` и отвечаем `DatabaseSearchReply` (`num=0` — в netDb
только сам i2pd-флудфилл, выборка пуста, это верно). Побочно найден баг
i2pd: при прямой отправке (без туннелей) exploratory-lookup уходит с
флагом `ROUTERINFO_LOOKUP` — `notes/i2pd-bugs.md`, пункт 14.

## Grep-выражения для следующей итерации

```sh
# наш код
grep -rn "exploratory_non_floodfills" src tests
grep -n "ExploratorySelection" -A40 src/netdb.rs
grep -n "fn exploratory_non_floodfills" -A20 src/router_context.rs

# эталон i2pd
grep -n "GetExploratoryNonFloodfill" -A45 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp
grep -n "NETDB_MAX_EXPLORATORY_SELECTION_SIZE\|NETDB_EXPLORATORY_SELECTION_UPDATE_INTERVAL" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.hpp
grep -n "CreateRoutingKey" -A10 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/IdentMetrics.cpp
```

## Остаётся

- ~~Разброс интервала публикации RI (105 с)~~ — сделано в итерации 4.
- ~~`DeliveryStatus` внутри garlic-clove'а~~ — сделано в итерации 6.
- Пересылка `DatabaseLookup`, когда мы не флудфилл (нужны туннели).
- `checkIsReal` в exploratory-выборке (`NETDB_TUNNEL_CREATION_RATE_THRESHOLD`):
  i2pd при низком success rate туннелей дополнительно требует профиль
  `IsReal`; у нас профилей пока нет.

---

# Итерация 2026-10-27 (4): разброс интервала публикации RI

## Статус

Порт `RouterContext::SchedulePublish` (`RouterContext.cpp:1462`):
обычный интервал публикации своего `RouterInfo` теперь
`ROUTER_INFO_PUBLISH_INTERVAL` + случайная добавка из
`[0, ROUTER_INFO_PUBLISH_INTERVAL_VARIANCE)` (`RouterContext.h:35,37`:
39 мин + до 105 с). Первая публикация (`ScheduleInitialPublish`) идёт
без разброса, как в i2pd.

Швы в `RouterPolicy`:
- `ri_publish_interval_variance()` — граница диапазона;
- `ri_publish_jitter(variance)` — сам сэмпл (`rand::random`), в тестах
  подменяется детерминированным значением.

Добавка пересчитывается при каждой успешной публикации и при
подтверждении `DeliveryStatus` — i2pd перепланирует таймер в
`SchedulePublish` в обоих случаях. Хранится в `Router::ri_publish_jitter_ms`.

Тесты `tests/router.rs`: `own_router_info_republish_is_delayed_by_jitter`
(600 с + 30 с разброса, подтверждение снимает ожидание),
`initial_publish_has_no_jitter`. `TestPolicy` по умолчанию даёт
нулевой разброс, поэтому старые тесты публикации не изменились.

## Grep-выражения для следующей итерации

```sh
# наш код
grep -rn "ri_publish_interval_variance\|ri_publish_jitter\|ri_publish_jitter_ms" src tests
grep -n "fn publish_own_ri_if_due" -A45 src/router.rs

# эталон i2pd
grep -n "SchedulePublish\b" -A12 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp
grep -n "ScheduleInitialPublish" -A12 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp
grep -n "ROUTER_INFO_PUBLISH_INTERVAL" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.h
```

## Остаётся

- ~~`DeliveryStatus` внутри garlic-clove'а~~ — сделано в итерации 6.
- Пересылка `DatabaseLookup`, когда мы не флудфилл (нужны туннели).
- `checkIsReal` в exploratory-выборке (`NETDB_TUNNEL_CREATION_RATE_THRESHOLD`):
  i2pd при низком success rate туннелей дополнительно требует профиль
  `IsReal`; у нас профилей пока нет.
- ~~Разброс периода тика~~ (`MANAGE_REQUESTS_INTERVAL` + до 300 мс) —
  сделано в итерации 5.
- Разброс интервала congestion-обновлений
  (`ROUTER_INFO_CONGESTION_UPDATE_INTERVAL_VARIANCE` = 130 с) — самого
  congestion-обновления у нас ещё нет.

---

# Итерация 2026-10-27 (5): разброс периода тика

## Статус

Порт `NetDbRequests::ScheduleManageRequests` (`NetDbRequests.cpp:335`):
период тика теперь `MANAGE_REQUESTS_INTERVAL` (400 мс) + случайная
добавка из `[0, MANAGE_REQUESTS_INTERVAL_VARIANCE)` (300 мс,
`NetDbRequests.h:27-28`), разброс пересчитывается на каждый тик.

- `RouterPolicy::tick_interval_variance()` — граница диапазона;
- шов случайности общий с публикацией RI: `ri_publish_jitter` заменён на
  `RouterPolicy::jitter(variance)` (i2pd тоже берёт `rng() % VARIANCE` в
  обоих местах);
- `Router::next_tick_period()` — интервал + свежий разброс;
- `run_until` больше не использует `tokio::time::interval` (у него
  фиксированный период и `MissedTickBehavior`), а переустанавливает
  `Sleep` после каждого тика, как i2pd ставит таймер заново.

Тесты `tests/router.rs`: `tick_period_includes_jitter` (400+250 мс через
подставленный `jitter`), `tick_period_without_variance_is_plain_interval`
(политика с нулевым разбросом даёт ровно `TICK_INTERVAL_MS`).

## Grep-выражения для следующей итерации

```sh
# наш код
grep -rn "next_tick_period\|tick_interval_variance\|fn jitter" src tests
grep -n "fn run_until" -A50 src/router.rs

# эталон i2pd
grep -n "ScheduleManageRequests" -A8 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDbRequests.cpp
grep -n "MANAGE_REQUESTS_INTERVAL" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDbRequests.h
```

## Остаётся

- ~~`DeliveryStatus` внутри garlic-clove'а~~ — сделано в итерации 6.
- Пересылка `DatabaseLookup`, когда мы не флудфилл (нужны туннели).
- `checkIsReal` в exploratory-выборке (`NETDB_TUNNEL_CREATION_RATE_THRESHOLD`):
  i2pd при низком success rate туннелей дополнительно требует профиль
  `IsReal`; у нас профилей пока нет.
- Разброс интервала congestion-обновлений
  (`ROUTER_INFO_CONGESTION_UPDATE_INTERVAL_VARIANCE` = 130 с) — самого
  congestion-обновления у нас ещё нет.
- Разброс интервала exploratory-запросов (`EXPLORATORY_REQUEST_INTERVAL`
  = 55 с, `_VARIANCE` = 170 с, `NetDbRequests.h:32-33`) — у нас нет
  исходящих exploratory-запросов, только ответы на входящие.

---

# Итерация 2026-10-27 (6): `DeliveryStatus` из garlic-clove'а

## Статус

i2pd `RouterContext::HandleCloveI2NPMessage` (`RouterContext.cpp:1275`)
прогоняет локальный clove через общий `HandleI2NPMessage`, поэтому
`DeliveryStatus` из garlic'а попадает в
`RouterContext::ProcessDeliveryStatusMessage` — в ту же сверку с токеном
публикации RI, что и прямой I2NP. У нас сверка живёт в `Router`, а
destination-ветка garlic — в `RouterContext`, поэтому статусы
передаются через шов:

- `RouterContext::pending_delivery_status: Vec<u32>` — `msg_id`
  локальных `DeliveryStatus`-clove'ов; наполняется в
  `process_local_clove`, забирается `take_pending_delivery_status()`;
- `Router::handle_garlic` после `context.handle_garlic` забирает их и
  отдаёт в новую `Router::confirm_delivery_status(from, msg_id)` (тело
  прежнего `handle_delivery_status` без разбора payload'а).

Роутерный garlic (`Noise_N`) не затронут: там clove'ы и раньше
возвращались как `I2npMessage` и шли через общий `handle_message`, так
что `DeliveryStatus` работал.

Тесты:
- `tests/router_context.rs::garlic_clove_delivery_status_is_surfaced_to_router`
  — `msg_id` доходит до `take_pending_delivery_status`, повторный забор
  пуст;
- `tests/router.rs::garlic_clove_delivery_status_confirms_publish` —
  подтверждение из clove'а снимает ожидание, по таймауту переотправки
  нет.

## Grep-выражения для следующей итерации

```sh
# наш код
grep -rn "pending_delivery_status\|confirm_delivery_status" src tests
grep -n "fn handle_garlic" -A45 src/router.rs
grep -n "I2npMessageType::DeliveryStatus" -A15 src/router_context.rs

# эталон i2pd
grep -n "HandleCloveI2NPMessage" -A15 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp
grep -n "PostDeliveryStatusMessage" -A25 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp
```

## Остаётся

- Пересылка `DatabaseLookup`, когда мы не флудфилл (нужны туннели).
- `checkIsReal` в exploratory-выборке (`NETDB_TUNNEL_CREATION_RATE_THRESHOLD`):
  i2pd при низком success rate туннелей дополнительно требует профиль
  `IsReal`; у нас профилей пока нет.
- Разброс интервала congestion-обновлений
  (`ROUTER_INFO_CONGESTION_UPDATE_INTERVAL_VARIANCE` = 130 с) — самого
  congestion-обновления у нас ещё нет.
- Разброс интервала exploratory-запросов (`EXPLORATORY_REQUEST_INTERVAL`
  = 55 с, `_VARIANCE` = 170 с, `NetDbRequests.h:32-33`) — у нас нет
  исходящих exploratory-запросов, только ответы на входящие.

---

# Итерация 2026-10-27 (7): свежесть входящего `RouterInfo`

## Статус

Порт проверок `NetDb::AddRouterInfo` (`NetDb.cpp:256-360`):

- новая запись отбрасывается, если `timestamp` из будущего дальше
  `NETDB_EXPIRATION_TIMEOUT_THRESHOLD` (2 мин) — `NetDb.cpp:317`;
- новая запись отбрасывается, если `timestamp` старше
  `NETDB_MAX_EXPIRATION_TIMEOUT` (27 ч) — `NetDb.cpp:318`;
- обновление с `timestamp` из будущего удаляет существующую запись
  целиком — `NetDb.cpp:270-284`.

Новый вариант `StoreHandling::Rejected(IdentHash)`; логи `warn!` как в
i2pd. Проверка живёт в `RouterContext::handle_database_store`, а не в
`NetDb::insert`: `insert` — низкоуровневое хранилище, им пользуются тесты
и прямая загрузка netDb (там синтетические timestamp'ы).

Правило про uptime (`now < ts + MAX` **или** uptime <
`NETDB_CHECK_FOR_EXPIRATION_UPTIME/10` = 60 с) не переносили: uptime
роутера у нас пока не считается. На практике оно нужно только чтобы не
отбросить весь bootstrap-netDb сразу после старта; TODO — ввести uptime
вместе с профилями роутеров.

Замечено при правке тестов: проверка свежести идёт по **системным**
часам (`now_ms()`), а не по `FakeClock` — в i2pd это
`GetMillisecondsSinceEpoch()`. Поэтому `tests/router.rs::foreign_ri`
датирует RI через `real_now_ms()`, а не `NOW_MS` (2023 год).

Тесты `tests/router_context.rs`: `handle_database_store_inserts_new_router`
(текущий timestamp), `..._updates_newer_ri`, `..._stale_is_reported`
(переведены на «сейчас»), новые `..._rejects_ri_from_future`,
`..._rejects_too_old_ri`, `..._updates_to_future_ri_removes_existing`.

Живой прогон против i2pd-стенда (`/tmp/opencode/iter7-live.log`): RI
i2pd принят, `RI в netDb=1`, предупреждений об отбраковке нет.

## Grep-выражения для следующей итерации

```sh
# наш код
grep -rn "StoreHandling::Rejected\|ri_timestamp_is_sane\|ri_is_from_future" src tests
grep -n "NETDB_MAX_EXPIRATION_TIMEOUT\|NETDB_EXPIRATION_TIMEOUT_THRESHOLD" src/netdb.rs
grep -n "pub fn handle_database_store" -A70 src/router_context.rs

# эталон i2pd
grep -n "bool NetDb::AddRouterInfo (const IdentHash& ident, const uint8_t * buf, int len, bool& updated)" -A60 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp
grep -n "NETDB_MAX_EXPIRATION_TIMEOUT\|NETDB_CHECK_FOR_EXPIRATION_UPTIME" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.hpp
```

## Остаётся

- `NetDb::insert` по-прежнему принимает недостижимые RI
  (`TODO(floodfill)` в `src/netdb.rs`) — в i2pd они отбрасываются на
  вставке, у нас фильтруются в выборе. Повторить отказ, когда все
  источники RI будут давать валидные адреса.
- Uptime-исключение из проверки свежести (см. выше) — нужен счётчик
  uptime роутера.
- `checkIsReal` в exploratory-выборке (`NETDB_TUNNEL_CREATION_RATE_THRESHOLD`):
  i2pd при низком success rate туннелей дополнительно требует профиль
  `IsReal`; у нас профилей пока нет.
- Периодическая очистка netDb `ExpireRouterInfos`
  (`NETDB_MIN_ROUTERS` = 90, uptime > 10 мин) — у нас нет.
- Разброс интервала congestion-обновлений
  (`ROUTER_INFO_CONGESTION_UPDATE_INTERVAL_VARIANCE` = 130 с) — самого
  congestion-обновления у нас ещё нет.
- Разброс интервала exploratory-запросов (`EXPLORATORY_REQUEST_INTERVAL`
  = 55 с, `_VARIANCE` = 170 с, `NetDbRequests.h:32-33`) — у нас нет
  исходящих exploratory-запросов, только ответы на входящие.
- ~~Пересылка `DatabaseLookup`, когда мы не флудфилл~~ — пункт был
  неверен: i2pd дропает lookup на не-флудфилле (`HandleI2NPMessage`
  (`I2NPProtocol.cpp:452`) вызывает `HandleDatabaseLookupMsg` только у
  флудфилла). `TODO(step-3b)` и модульный TODO убраны.

---

# Итерация 2026-10-27 (8): исходящие exploratory-запросы

## Статус

Порт `NetDbRequests::HandleExploratoryTimer` + `NetDbRequests::Explore`
(`NetDbRequests.cpp:478-551`): роутер сам заводит пачку поисков случайных
ключей, чтобы флудфиллы рассказали ему о незнакомых роутерах.

- `Router::next_exploratory_interval(num_routers)` — точный i2pd-расчёт:
  при netDb меньше `EXPLORATORY_SMALL_NETDB_ROUTERS` (2500) интервал
  `(55 + rng() % 55) / 2`, иначе `55 + rng() % 170`;
- `Router::run_exploratory` — `exploratory_target_count` = `800/|netDb|`,
  зажатое в `[1, 9]` (чистая функция, проверяется тестом), случайные
  `target`'ы из `RouterPolicy::exploratory_targets`, регистрация через
  `RouterContext::request_exploratory`; запросы уходят в том же тике
  обычным `tick_netdb_requests`;
- пустой netDb — пачка пропускается с `warn!` (i2pd пишет про неудачный
  reseed);
- срок пересчитывается после каждой пачки (свежий разброс), как i2pd
  переставляет таймер в `ScheduleExploratory`.

Швы `RouterPolicy`: `exploratory_interval`, `exploratory_interval_variance`,
`exploratory_targets(count)`. В `TestPolicy` exploratory по умолчанию
выключен (`NEVER_EXPLORATORY` = 24 ч) — иначе тесты, двигающие часы на
минуты, получали бы лишние `DatabaseLookup`; `with_exploratory_interval` и
`with_jitter` включают и фиксируют значения.

Тесты `tests/router.rs`: `exploratory_target_count_matches_i2pd`,
`next_exploratory_interval_halves_for_small_netdb`,
`exploratory_requests_are_sent_after_interval` (9 запросов ровно в срок,
`lookup_type=Exploratory`, повторный тик молчит),
`exploratory_is_skipped_when_netdb_is_empty`.

Живой прогон против i2pd-флудфилла (`/tmp/opencode/expl-out.log`,
`notes/router-live-i2pd.md`): наш роутер отправил 9 exploratory-lookup'ов
с `flags=12` (0x0C), i2pd разобрал их и ответил `Exploratory close to ...`
+ `DatabaseSearchReply` с `num=0` (в его netDb только он сам).

## Grep-выражения для следующей итерации

```sh
# наш код
grep -rn "next_exploratory_interval\|run_exploratory\|exploratory_target_count" src tests
grep -n "next_exploratory_ms" -B3 -A3 src/router.rs
grep -n "fn tick" -A45 src/router.rs

# эталон i2pd
grep -n "HandleExploratoryTimer" -A25 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDbRequests.cpp
grep -n "void NetDbRequests::Explore" -A45 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDbRequests.cpp
grep -n "EXPLORATORY_REQUEST_INTERVAL" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDbRequests.h
```

## Остаётся

- `Explore` в i2pd шлёт флудфиллу ещё и `DatabaseStore` со своим RI, когда
  идёт через туннели (`NetDbRequests.cpp:504-512`); у нас нет туннельной
  ветки — прямая отправка этого не делает и в i2pd.
- `IsOnline()`/`IsRunning()` проверка перед exploratory
  (`NetDbRequests.cpp:538`) — у нас нет состояния «онлайн».
- `NetDb::insert` принимает недостижимые RI (`TODO(floodfill)` в
  `src/netdb.rs`) — в i2pd они отбрасываются на вставке.
- Uptime-исключение из проверки свежести RI (см. итерацию 7).
- `checkIsReal` в exploratory-выборке (`NETDB_TUNNEL_CREATION_RATE_THRESHOLD`):
  нужны профили роутеров.
- Периодическая очистка netDb `ExpireRouterInfos` (`NETDB_MIN_ROUTERS` =
  90, uptime > 10 мин) — нужны профили/uptime/транспорты.
- Разброс интервала congestion-обновлений
  (`ROUTER_INFO_CONGESTION_UPDATE_INTERVAL_VARIANCE` = 130 с) — самого
  congestion-обновления у нас ещё нет.

---

# Итерация 2026-10-27 (9): кэш завершённых запросов

## Статус

Порт `REQUEST_CACHE_TIME` и ветки `ManageRequests` в i2pd
(`NetDbRequests.h:37`, `NetDbRequests.cpp:218-257`): завершённый обычный
запрос не удаляется сразу, а остаётся в пуле `REQUEST_CACHE_TIME`
(= `MAX_REQUEST_TIME + 40000` = 49 500 мс) и блокирует повторный запрос
того же RI.

Зачем: `DatabaseSearchReply` по одному и тому же ключу приходит пачками;
без кэша мы бы каждый раз заводили новый запрос и ходили по кругу к тем же
флудфиллам. i2pd на `CreateRequest` отвечает `nullptr` — «is requested
already or cached» (`NetDbRequests.cpp:158-176`).

- `REQUEST_CACHE_TIME_MS = MAX_REQUEST_TIME_MS + 40_000`;
- `NetDbRequests::new_request` возвращает `false`, если запись активна
  **или** ещё в кэше; просроченная заменяется новым запросом с нуля;
- `NetDbRequests::is_cached(req, now_ms)` — только для не-exploratory и
  пока `now < creation + REQUEST_CACHE_TIME`;
- `NetDbRequests::tick` → `retain(is_active || is_cached)`: exploratory
  удаляется тем же тиком (как `dest->Fail(); erase(it)` в
  `ManageRequests`), обычный живёт до границы кэша;
- `cached_len()` — для тестов/диагностики: сколько неактивных записей
  сейчас в кэше;
- из module-doc убран пункт «Что НЕ реализовано: кэш завершённых
  запросов».

Тесты `tests/netdb_requests.rs`:
`new_request_restarts_only_after_cache_expires`,
`exploratory_is_not_cached`,
`tick_keeps_completed_request_until_cache_expires`,
`tick_fails_after_max_request_time` (теперь проверяет, что запись осталась
в кэше и удаляется на его границе). Файл: 24 passed.

## Grep-выражения для следующей итерации

```sh
# наш код
grep -n "REQUEST_CACHE_TIME_MS\|is_cached\|cached_len" -B3 -A6 src/netdb_requests.rs
grep -rn "REQUEST_CACHE_TIME_MS" src tests

# эталон i2pd
grep -n "REQUEST_CACHE_TIME" -B3 -A3 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDbRequests.h
grep -n "void NetDbRequests::ManageRequests" -A45 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDbRequests.cpp
grep -n "CreateRequest" -A20 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDbRequests.cpp
```

## Остаётся

- `RequestedDestination` pool (`REQUESTED_DESTINATIONS_POOL_CLEANUP_INTERVAL`
  = 191 с): в i2pd это отдельный пул объектов под аллокации, у нас
  `HashMap` — смысла нет, пока не появится профилирование.
- `FindRequest` по `ident`: у нас есть `get`, поведение то же.
- `NetDb::insert` принимает недостижимые RI (`TODO(floodfill)` в
  `src/netdb.rs`) — в i2pd они отбрасываются на вставке.
- Uptime-исключение из проверки свежести RI (см. итерацию 7).
- `checkIsReal` в exploratory-выборке (`NETDB_TUNNEL_CREATION_RATE_THRESHOLD`):
  нужны профили роутеров.
- Периодическая очистка netDb `ExpireRouterInfos` (`NETDB_MIN_ROUTERS` =
  90, uptime > 10 мин) — нужны профили/uptime/транспорты.
- Congestion-обновления своего RI (`ROUTER_INFO_CONGESTION_UPDATE_INTERVAL`
  = 660 с + разброс 130 с, `RouterContext.cpp:1584-1620`): нужен уровень
  загрузки, которого у нас нет.

---

# Итерация 2026-10-27 (10): отказ недостижимых RI на вставке

## Статус

Порт ветки достижимости `NetDb::AddRouterInfo` (`NetDb.cpp:255-372`):
недостижимый `RouterInfo` больше не попадает в netDb.

До этого `NetDb::insert` принимал всё подряд, а фильтр жил в выборе
(`closest_routers`/`closest_floodfills`/`exploratory_*`): RI без адресов
или с чужим `netId` занимал место в мапе и участвовал в лимитах, хотя
i2pd такие записи выкидывает сразу.

- `NetDb::add_router_info(ri) -> InsertOutcome` — путь для RI из сети:
  - новый недостижимый RI не кладём (`NetDb.cpp:315`:
    `!IsUnreachable () && HasValidAddresses ()`);
  - обновление, принёсшее недостижимый RI, **удаляет** запись целиком
    (`NetDb.cpp:272-284`), как и обновление «из будущего»;
  - недостижимый RI, который не новее имеющегося, ничего не трогает —
    i2pd сначала проверяет `IsNewer`, потом достижимость;
- `InsertOutcome` (`Inserted`/`Updated`/`Stale`/`Rejected` + `is_changed`)
  — явный результат вместо i2pd-флага `updated`: вызывающему нужно
  отличать «просто старая версия» от «отвергнут недостижимый»;
- `NetDb::insert` остался «сырой» вставкой в мапу (`m_RouterInfos.insert`)
  для тестов и будущей загрузки netDb с диска; его доки обновлены;
- `RouterContext::handle_database_store` перешёл на `add_router_info` и
  мапит `Rejected` в `StoreHandling::Rejected` с `warn!`.
  `StoreHandling::Rejected` теперь документирует и недостижимость.

Шов прежний — `netdb::Reachability` (`I2pdReachability` в проде,
`AcceptAllReachability` для синтетики). Правило «флудфилл без профиля не
считается настоящим» (`NetDb.cpp:297`) не переносили: профилей пиров нет.

## Тесты

`tests/netdb.rs`: `add_router_info_inserts_reachable`,
`add_router_info_rejects_unreachable_new_entry`,
`add_router_info_reports_stale`,
`add_router_info_removes_entry_on_unreachable_update`,
`add_router_info_keeps_entry_when_unreachable_is_older`,
`add_router_info_updates_reachable_newer`.

`tests/router_context.rs`: `handle_database_store_rejects_unreachable_ri`,
`handle_database_store_unreachable_update_removes_existing`. Заодно
хелперы `foreign_ri`/`ri_pair` и garlic-тест стали собирать RI с
`router.version` + `netId` (+ адрес) — иначе они теперь отвергаются на
вставке.

Живой прогон против стенда i2pd (`/tmp/opencode/iter10-live.log`):
DatabaseStore=1, `RI в netDb=1` — RI i2pd проходит проверку и не
отвергается.

## Grep-выражения для следующей итерации

```sh
# наш код
grep -n "add_router_info\|InsertOutcome" -B3 -A10 src/netdb.rs
grep -rn "add_router_info\|InsertOutcome" src tests
grep -n "fn handle_database_store" -A60 src/router_context.rs

# эталон i2pd
grep -n "bool NetDb::AddRouterInfo" -A70 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp
grep -n "m_Requests->RequestComplete (ident, r)" -B25 -A5 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp
```

## Остаётся

- Полная ветка `NetDb::AddRouterInfo` про флудфиллы: `IsEligibleFloodfill`,
  `NETDB_NUM_FLOODFILLS_THRESHOLD`, `profile->IsReal ()` (`NetDb.cpp:297`) —
  нужны профили пиров.
- `NetDb::SetUnreachable` по профилю (`NetDb.cpp:704`) — профилей нет.
- Свежесть по uptime (`NETDB_CHECK_FOR_EXPIRATION_UPTIME/10`, см.
  итерации 7 и 9) — нет счётчика uptime.
- Периодическая очистка netDb `ExpireRouterInfos` (`NETDB_MIN_ROUTERS` =
  90, uptime > 10 мин) — нужны профили/uptime/транспорты.
- Congestion-обновления своего RI (`ROUTER_INFO_CONGESTION_UPDATE_INTERVAL`
  = 660 с + разброс 130 с, `RouterContext.cpp:1584-1620`) — нужен уровень
  загрузки, которого у нас нет.

---

# Итерация 2026-10-27 (11): участие в чужих туннелях по i2pd

## Статус

`src/tunnel_participating.rs` приведён к `TransitTunnel.cpp`; появились
тесты `tests/tunnel_participating.rs` (14 штук). Модуль по-прежнему не
подключён к `RouterContext`/`Router` — это следующий шаг.

Исправлены две ошибки прежней модели:

1. **Ответ на построение шёл не туда.** Старый код считал, что
   `ShortTunnelBuildReply` возвращается по цепочке хопов назад
   (`ReplyHandling::Forward` + `handle_build_reply`). В i2pd
   build-сообщение идёт **вперёд**: каждый хоп вписывает ответ в свою
   запись и пересылает тело следующему, а последний (endpoint) сам шлёт
   `ShortTunnelBuildReply` создателю через reply-туннель
   (`TransitTunnel.cpp:455-497`). `ReplyHandling`, `handle_build_reply`,
   `read_reply`, `by_msg_id` и поле `keys` у `ParticipatingTunnel`
   удалены.
2. **Хоп применял `TunnelDecryption`, а не `TunnelEncryption`.**
   `TransitTunnel::EncryptTunnelMsg` (`TransitTunnel.cpp:35-42`) на
   входящем `TunnelData` вызывает `TunnelEncryption::Encrypt`: создатель
   накладывал слои через `Decrypt`, и `E_i ∘ D_i = id`. Прежний код
   делал `decrypt` + `encrypt`, то есть identity: туннель не работал.
   Теперь одна операция `encrypt_tunnel_data` для всех ролей.

Новое API:

- `BuildNext::{Forward { ident, body }, Reply { ident, tunnel_id, message }}`
  — что делать с телом после нашего хопа;
- `BuildHandling::{Accepted, Rejected}` вместо тела ответа отдают
  `send_msg_id` и `next`;
- `build_reply_message(msg_id, &ShortTunnelBuildBody) -> Result<I2npMessage>`
  — публичный конструктор `ShortTunnelBuildReply`.

Записи поздних хопов в исходном теле не адресуемы: создатель
пред-расшифровывает их ключами ранних хопов (`Tunnel::Build`), и
`find_record_for` находит только запись первого хопа. Тест
`later_records_open_only_after_previous_hop` это фиксирует.

## Тесты

`tests/tunnel_participating.rs`:

- построение: `outbound_build_goes_forward_and_endpoint_replies`,
  `single_hop_is_endpoint_and_replies_to_creator`,
  `inbound_last_hop_forwards_to_creator`;
- отказы/дубли: `rejection_keeps_forwarding_and_creator_sees_code`,
  `duplicate_receive_tunnel_is_rejected`,
  `transit_without_next_tunnel_is_rejected`,
  `zero_receive_tunnel_is_rejected`, `expired_request_is_rejected`;
- `TunnelData`: `transit_reencrypts_and_endpoint_delivers`,
  `tunnel_data_for_unknown_tunnel_is_ignored`;
- прочее: `foreign_record_is_not_ours_and_body_is_untouched`,
  `later_records_open_only_after_previous_hop`,
  `expired_tunnel_is_cleaned_up`, `accepted_reply_carries_configured_bandwidth`.

`cargo clippy --all-targets` чист; `cargo test --all-targets` зелёный
(флап `ntcp2_pool::pool_connect_to_uses_explicit_address` при
параллельном прогоне перезапускается файлом отдельно).

## Grep-выражения для следующей итерации

```sh
# наш код
grep -n "handle_build_request\|handle_tunnel_data\|BuildNext\|build_reply_message" -B3 -A15 src/tunnel_participating.rs
grep -rn "TunnelParticipation\|TunnelDataAction\|BuildHandling" src
grep -n "ShortTunnelBuild\|TunnelData" -B3 -A20 src/router_context.rs
grep -n "fn tick" -A40 src/router.rs

# эталон i2pd
grep -n "HandleShortTransitTunnelBuildMsg" -A80 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/TransitTunnel.cpp
grep -n "TransitTunnelParticipant::HandleTunnelDataMsg\|TransitTunnelEndpoint::HandleTunnelDataMsg\|TransitTunnelGateway::HandleTunnelDataMsg" -A25 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/TransitTunnel.cpp
grep -n "PostTunnelData\|ProcessTunnelDataMsg" -A25 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Tunnel.cpp
```

## Остаётся

- Подключить `TunnelParticipation` к `RouterContext`/`Router`:
  `ShortTunnelBuild`/`ShortTunnelBuildReply`/`TunnelData` из I2NP-цикла,
  `cleanup` в `Router::tick`, отправка `BuildNext` через транспорт.
- Variable-tunnel-build (`BuildHandling` пока только short).
- Учёт нагрузки/приоритетов при отказе: сейчас единственная причина —
  «нет места» (`BuildRetCode::Bandwidth`); i2pd считает congestion
  (`TransitTunnel.cpp:355-377`).
- `IBGWHandler`-логика выбора локальной доставки: `TunnelDataAction::Delivered`
  пока отдаёт блоки вызывающему.
- Прежние крупные пункты (профили/uptime/`IsEligibleFloodfill`,
  `SetUnreachable`, congestion-обновления RI) — см. итерацию 10.

---

# Итерация 2026-10-27 (12): участие в туннелях подключено к роутеру

## Статус

`TunnelParticipation` стал частью `RouterContext`:

- поле `tunnels`, создаётся в `RouterContext::new` с нашим
  `own_ident_hash` и **копией router encryption key** (тот же ключ, что
  у garlic: `CreateBuildRequestRecord` шифрует записи на него);
- `RouterContext::tunnels()/tunnels_mut()`, `expire_tunnels(now_ms)`
  (i2pd `TransitTunnels::ManageTunnels`, `TransitTunnel.cpp:531`);
- в публичный API добавлен `build_request_message` (пересылка тела
  следующему хопу с `send_msg_id` из нашей записи).

`Router::handle_message` теперь обрабатывает:

- `ShortTunnelBuild` → `handle_build_request`; `BuildNext::Forward`
  отправляется как `ShortTunnelBuild`, `BuildNext::Reply` — как
  `ShortTunnelBuildReply` (общий `send_build_next`);
- `TunnelData` → `handle_tunnel_data`; транзит пересылается,
  `Delivered`-блоки с `Delivery::Local` рекурсивно уходят в
  `handle_message` (через `Box::pin`), `Tunnel`/`Router` пока только
  логируются как TODO (нет исходящих туннелей);
- `Router::tick` вызывает `expire_tunnels`.

## Тесты

`tests/router.rs`:
`short_tunnel_build_is_accepted_and_forwarded`,
`short_tunnel_build_endpoint_replies_to_creator`,
`tick_expires_participating_tunnels`,
`tunnel_data_is_forwarded_through_participating_tunnel`,
`tunnel_data_for_unknown_tunnel_is_dropped`. Запись собирается на публичный
router encryption key из `RouterContext::config()`, поэтому тест заодно
проверяет, что `TunnelParticipation` и garlic используют одну пару; для
`TunnelData` слой накладывается производными ключами из
`encrypt_short_request` (в записи `layer_key`/`iv_key` не передаются).
Тест `unimplemented_tunnel_message_reaches_observer` заменил прежний
`tunnel_message_reaches_observer`: `TunnelData` больше не «необработан».

`cargo test --all-targets` зелёный (флап `ntcp2`/`ntcp2_pool`
перезапускается отдельным файлом), `cargo clippy --all-targets` чист.

## Grep-выражения для следующей итерации

```sh
grep -n "handle_short_tunnel_build\|handle_tunnel_data\|send_build_next\|expire_tunnels" -B3 -A20 src/router.rs
grep -n "tunnels\|expire_tunnels" -B2 -A8 src/router_context.rs
grep -n "Delivery::Tunnel\|Delivery::Router" -B5 -A10 src/router.rs
grep -n "SendTunnelDataMsg\|HandleTunnelDataMsg" -A30 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/TransitTunnel.cpp
```

## Остаётся

- Исходящие/входящие **свои** туннели (`TunnelPool`), тогда станут
  возможны `Delivery::Tunnel`/`Delivery::Router`, `TunnelGateway` и
  `ShortTunnelBuildReply` на создателе.
- Variable-tunnel-build.
- Учёт нагрузки/congestion при отказе (`TransitTunnel.cpp:355-377`).
- «Не наша запись» в `ShortTunnelBuild`: сейчас только лог — i2pd
  пересылает тело дальше, но у нас нет данных о следующем узле.

---

# Итерация 2026-10-27 (13): исходящий туннель создателя (`OutboundTunnel`)

## Статус

Готово, лежит в индексе (не закоммичено): `src/outbound_tunnel.rs`
(211 строк), `tests/outbound_tunnel.rs` (2 теста), экспорт в
`src/lib.rs`. `cargo test --all-targets` зелёный,
`cargo clippy --all-targets` чист.

## Что делает

- `OutboundTunnel::new(config, hop_publics, creator)` — конфиг хопов +
  статические X25519-ключи хопов; отвергает inbound-конфиг и
  несовпадение числа ключей.
- `build(reply_msg_id, request_time_minutes, rng)` —
  `build_short_tunnel_request` (`tunnel_build_message.rs`), ключи слоёв
  сохраняются в `TunnelConfig`, `TunnelLayerChain::from_config`.
- `process_reply(&mut ShortTunnelBuildBody)` — `process_short_build_reply`,
  результат (`BuildReplyResult`) запоминается, `is_established()`.
- `wrap(i2np, rng)` / `wrap_message` — один фрагмент с
  `Delivery::Local` (`flag=0`, 16-битная длина), слои накладываются от
  последнего хопа к первому (`Tunnel::EncryptTunnelMsg`,
  `Tunnel.cpp:222-231` у `a75bfb78`).
- `first_hop()` — кому отправлять `ShortTunnelBuild`/`TunnelData`.

Чего нет: выбора хопов и пула (`TunnelPool`), входящих туннелей,
`TunnelTest`/пересоздания, `TunnelGateway`, транспорта.

## Тесты

`tests/outbound_tunnel.rs`: `build_wrap_and_process_reply` (3 хопа:
build → reply → wrap → прогон через `TunnelParticipation` →
`parse_tunnel_message`), `rejection_leaves_tunnel_unestablished`
(хоп с `max_tunnels = 0`).

## Grep-выражения

```sh
grep -rn "OutboundTunnel\|outbound_tunnel" src tests
grep -rn "build_short_tunnel_request\|process_short_build_reply" src
grep -n "EncryptTunnelMsg\|Tunnel::Build" -A30 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Tunnel.cpp
grep -n "class OutboundTunnel" -A40 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Tunnel.h
```

## Остаётся

- `TunnelPool`: выбор хопов, поддержание N туннелей, `SetRecreated`
  (`9e3e5165`), re-clamp variance (`6c11b662`).
- Подключить пул к `Router`/`RouterContext`, тогда станут возможны
  `Delivery::Tunnel`/`Delivery::Router`.
- Правило числа записей — см. итерацию 14 (меняет `build`).

---

# Итерация 2026-12-07 (14): число записей в tunnel build по новому i2pd

## Статус

Готово (не закоммичено). Найдено при сверке с `3.0.0-244-ga75bfb78`
(`notes/i2pd-baseline.md`). `cargo test --all-targets` зелёный,
`cargo clippy --all-targets` чист.

Сделано:

- `TunnelConfig::num_records()` / `set_num_records()` — выбранное число
  живёт в конфиге (`0` = ещё не выбиралось), поэтому пересборка тем же
  конфигом не перебрасывает cover; аналог `Tunnel::m_NumRecords` +
  `SetNumRecords` при пересоздании в `TunnelPool`.
- `tunnel_build_message::choose_num_records(num_hops, rng)` — правило
  `recordClass = hops + 1`, 4/5/8 и cover 1 из 16.
- `build_short_tunnel_request` берёт число из конфига, иначе выбирает и
  запоминает.
- Тесты: `choose_num_records_matches_i2pd_classes`,
  `cover_appears_about_one_in_sixteen`, `record_counts_for_all_hop_numbers`
  (outbound и inbound), `num_records_survives_rebuild`,
  `four_hop_outbound_uses_five_records_and_keeps_it_on_rebuild`,
  `end_to_end_inbound_four_hops_uses_five_records`.

## Что изменилось в i2pd

(`c4c5ad15`, `d6f991a6`, `7132bd07`, `e5c3ef3b`; `libi2pd/Tunnel.cpp`)

```cpp
const int STANDARD_NUM_RECORDS = 4;   // ShortTunnelBuild
const int MEDIUM_NUM_RECORDS   = 5;   // cover для 4-хоповых inbound
const int MAX_NUM_RECORDS      = 8;
const int NUM_RECORDS_COVER_RATE = 16; // 1 из 16 short-build несёт 5-ю запись

int recordClass = insertPhonyRecord ? numHops : numHops + 1;
if (recordClass <= STANDARD_NUM_RECORDS)
    numRecords = (rng() % NUM_RECORDS_COVER_RATE) ? 4 : 5;
else if (recordClass <= MEDIUM_NUM_RECORDS) numRecords = 5;
else                                        numRecords = 8;
```

То есть число записей считается по **hops + 1** в обе стороны (у
inbound создатель уже учтён phony-записью), чтобы размер сообщения не
выдавал направление туннеля; 1 из 16 «коротких» сборок несёт лишнюю
5-ю запись как cover. Выбранное число запоминается в конфиге и в
`Tunnel::m_NumRecords`, чтобы rebuild того же пути не менял размер.
Тип I2NP-сообщения при этом всё равно `ShortTunnelBuild`
(`FillI2NPMessageHeader`, `Tunnel.cpp:115`), меняется только размер
буфера.

## Что у нас было

`src/tunnel_build_message.rs:126`:

```rust
let num_records = if total <= STANDARD_NUM_RECORDS { 4 } else { 8 };
```

где `total = n + insert_phony`. Для inbound это совпадало с
`recordClass`, для **outbound — нет**: 4-хоповый исходящий собирал 4
записи вместо 5 (класс `hops + 1`). Cover-политики и хранения
`num_records` не было.

## Тестируемый шов (сделан)

`choose_num_records(num_hops, rng)` + `TunnelConfig::set_num_records`:

- outbound 4 хопа → 5;
- outbound 3 хопа → 4, а при `rng % 16 == 0` → 5;
- inbound 3 хопа (2 + phony) → 4;
- inbound 4 хопа (3 + phony) → 5;
- ≥5 хопов в любую сторону → 8;
- повторный build того же `TunnelConfig` сохраняет прежнее число
  (аналог `GetNumRecords`/`SetNumRecords`).

Поле хранить в `TunnelConfig` (и/или в `OutboundTunnel`), чтобы
`build()` не пересчитывал cover при пересборке.

## Grep-выражения

```sh
grep -n "STANDARD_NUM_RECORDS\|NUM_TUNNEL_BUILD_RECORDS\|num_records" src/tunnel_build_message.rs src/short_tunnel_build.rs src/tunnel_config.rs
grep -n "recordClass\|NUM_RECORDS_COVER_RATE\|GetNumRecords\|SetNumRecords" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Tunnel.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Tunnel.h /home/u_uu/Documents/o/code/c/I2PD/libi2pd/TunnelConfig.h
grep -rn "build_short_tunnel_request\|OutboundTunnel::build" src tests
```

## Остаётся

- `SetRecreated` и `TunnelPool::Reconfigure` — в итерации про пул.
- Inbound-сторона приёма `ShortTunnelBuild` с 5 записями и `num_records`
  из сообщения — уже разбирается по счётчику из тела, отдельных правок не
  потребовалось.

---

# Итерация 2026-12-07 (15): SSU2 — лимит недособранных и Address-блок

## Статус

Готово (не закоммичено). `cargo test --all-targets` зелёный,
`cargo clippy --all-targets` чист.

Сделано:

- `ssu2_fragments::{MAX_NUM_INCOMPLETE_MESSAGES (256),
  INCOMPLETE_MESSAGES_EVICTION_TIMEOUT (5 с)}` и приватный `admit_new`,
  повторяющий i2pd буквально: проверка только для нового `msg_id`,
  строгое `>`, эвикция записей с `now >= last + 5`, дроп нового
  фрагмента, если ни одной не выброшено. Подключено в
  `handle_first_fragment` и `handle_follow_on_fragment` (+ `warn!`).
- `Ssu2DataSession::cleanup(now, policy)` — приёмная часть i2pd `CleanUp`:
  `IncompleteMessages::cleanup` по
  `policy.incomplete_messages_cleanup_timeout()` и
  `ReceivedMsgIds::cleanup`. Раньше оба шва не вызывались ниоткуда.
  Теперь `cleanup` зовётся в `Ssu2Pool::tick_session` каждый тик (у i2pd —
  раз в 72 с; у нас так же, как проверка `Path Challenge`).
- `Ssu2DataSession::apply_address` — `Address`-блок игнорируется в
  состояниях `TokenRequestReceived`/`SessionRequestReceived`.
- Тесты: 5 новых в `tests/ssu2_fragments.rs` (дроп при полном наборе,
  эвикция по 5 с, приём известного `msg_id` за пределом, дроп follow-on,
  константы), тест сборки из одних только отложенных продолжений,
  и 2 в `tests/ssu2_engine.rs` (Address игнорируется в
  неаутентифицированных состояниях и принимается в `Established`).

## Что делаем

1. **Лимит `IncompleteMessages`** (`253b060a`, `f20c084e`):
   `SSU2_MAX_NUM_INCOMPLETE_MESSAGES = 256`,
   `SSU2_INCOMPLETE_MESSAGES_EVICTION_TIMEOUT = 5` с. Перед вставкой
   нового недособранного сообщения: если размер **больше** лимита,
   выбросить записи с `now >= last_insert_time + 5s`; если не выброшено
   ни одной — дропнуть новый фрагмент (лог warning). Правило применяется
   и к first fragment, и к follow-on. У нас
   `IncompleteMessages::incomplete: BTreeMap<u32, IncompleteMessage>` без
   предела (`src/ssu2_fragments.rs`).
2. **Address-блок только аутентифицированным** (`6a8fb1cf`): не
   применять `BlockEvent::Address` в состояниях `TokenRequestReceived` и
   `SessionRequestReceived`, иначе источник можно спуфить и подменить наш
   внешний IP. У нас `Ssu2Engine::apply_event` обновляет
   `external_address` без проверки состояния (см. `src/ssu2_engine.rs`).
3. **Нормализация собранного сообщения** (`8f51358f`): i2pd вызывает
   `msg->FromNTCP2 ()` и для сообщения, собранного из out-of-sequence
   follow-on. У нас `ntcp2`-представление выставляется первым
   фрагментом; проверить, что при сборке из follow-on без first
   fragment заголовок/`msg_id` и флаг `is_last` трактуются так же, и
   отразить это в тесте.

## Тестируемый шов

- `IncompleteMessages` уже принимает явный `now: Duration` — добавить
  `with_limit(n)`/константу и тест на эвикцию/дроп.
- Состояние сессии в `Ssu2Engine` доступно — гейт по состоянию
  реализуется без новых швов; в `ssu2_peer_test` есть фейковый sink с
  `on_address`.

## Grep-выражения

```sh
grep -n "SSU2_MAX_NUM_INCOMPLETE_MESSAGES\|SSU2_INCOMPLETE_MESSAGES_EVICTION_TIMEOUT" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.h
grep -n "HandleFirstFragment\|HandleFollowOnFragment" -A45 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp
grep -n "eSSU2BlkAddress" -A8 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp
grep -n "FromNTCP2" -B8 -A4 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp
grep -rn "IncompleteMessages\|handle_first_fragment\|handle_follow_on_fragment" src tests
grep -rn "BlockEvent::Address\|external_address" src
```

## Остаётся

- После `cleanup` в `tick_session` гонять тест на то, что сессия с
  висящими недособранными не «протекает» бесконечно (сейчас покрыто
  уровнем `IncompleteMessages`).
- Перепроверить §1–§9, §17, §20 из `notes/i2pd-bugs.md` на новом дереве
  (SSU2/ECIES-код переписан, номера строк устарели).

---

# Итерация 2026-12-07 (16): входящий туннель создателя (`InboundTunnel`)

## Статус

Готово (не закоммичено). Пара к итерации 13: без входящего туннеля пул
(`TunnelPool`) бесполезен, а `Delivery::Tunnel`/`Delivery::Router` некуда
доставлять.

Найдено по ходу (важно, отличается от outbound): у inbound-туннеля
последний настоящий хоп **не** помечен endpoint'ом — `TunnelConfig::inbound`
вызывает `set_next_ident(our_ident)` (`TunnelConfig.cpp:181-184`), т.е.
`isEndpoint = false`. Поэтому хоп не делает собственный
`ShortTunnelBuildReply`, а пересылает создателю сам `ShortTunnelBuild`
(`TransitTunnel.cpp:496-502`), и `Tunnels::HandleShortTunnelBuildMsg`
сопоставляет его с ожидающим входящим туннелём по `msgID = replyMsgID`
(`Tunnel.cpp:739-757`). Наш `InboundTunnel::process_reply` разбирает
именно это тело; phony-запись (наш `to_peer`) никто не обрабатывает — она
только cover, её индекс в разборе не используется.

## Что делаем

1. `src/inbound_tunnel.rs` — `InboundTunnel` поверх готовых примитивов:
   `TunnelConfig::inbound` → `build_short_tunnel_request` (с phony-записью,
   если хопов < 8) → `process_short_build_reply`, как у
   `OutboundTunnel`, но по пришедшему обратно `ShortTunnelBuild`
   (см. «Статус»).
2. `InboundTunnel::decrypt(&TunnelDataBody)` — снять **все** слои
   (`TunnelLayerChain::decrypt_tunnel_data`, порядок «последний хоп
   первым»), проверив, что `tunnel_id` совпадает с
   `TunnelConfig::tunnel_id()` (для inbound это `next_tunnel_id`
   последнего хопа — ID, на котором последний хоп отдаёт пакет нам).
3. `tunnel_id()` / `config()` / `is_established()` / `process_reply()`.

Логика слоёв (важно, чтобы не перепутать направление):

- хопы **добавляют** по слою на каждом шаге (`TunnelEncryption::Encrypt`,
  `TransitTunnel::EncryptTunnelMsg`, `TransitTunnelGateway` через
  `m_Gateway.SendBuffer`);
- создатель снимает все слои тем же проходом, что и в
  `Tunnel::EncryptTunnelMsg` (`Tunnel.cpp:238-247`) — `Decrypt` по
  `m_Hops` от последнего к первому. Это ровно
  `TunnelLayerChain::from_config` + `decrypt_tunnel_data`, что уже
  проверено на outbound-тестах;
- поэтому `InboundTunnel::decrypt` == `TunnelLayerChain::decrypt_tunnel_data`,
  а не «снять один слой последнего хопа».

## Тестируемый шов

`tests/inbound_tunnel.rs`:

- build 3 хопов: записи приняты, `is_established()`;
- построить plaintext-туннельное сообщение
  (`build_plain_tunnel_message`), прогнать через
  `TunnelEncryption` каждого хопа в прямом порядке (как это делают хопы),
  подменить `tunnel_id` на `config.tunnel_id()` и убедиться, что
  `InboundTunnel::decrypt` возвращает исходный plaintext, а
  `parse_tunnel_message` — тот же `Delivery::Local`-блок;
- неверный `tunnel_id` — ошибка;
- `decrypt` до `build` — ошибка;
- 4 хопа → 5 записей (класс `hops + 1` из итерации 14).

## Grep-выражения

```sh
grep -n "InboundTunnel\|HandleTunnelDataMsg" -B4 -A18 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Tunnel.cpp
grep -n "HandleShortTunnelBuildMsg" -A25 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Tunnel.cpp
grep -n "if (isEndpoint)" -B30 -A25 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/TransitTunnel.cpp
grep -n "SetNextIdent\|CreatePhonyHop" -B4 -A12 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/TunnelConfig.cpp
grep -rn "OutboundTunnel\|TunnelLayerChain" src tests
grep -n "fn tunnel_id\|fn inbound" -A12 src/tunnel_config.rs
```

## Остаётся

- `TunnelPool`: выбор хопов, N входящих + N исходящих, связывание
  (`LeaseSet` выдаёт `first_hop_tunnel_id` входящего туннеля) —
  сделано в итерации 17, осталась интеграция с `NetDb`/`Router`.
- `TunnelTest`/`SetRecreated`/re-clamp variance — сделан
  `recreated`-гейт и `due_for_recreation`; `TunnelTest` отложен.
- `TunnelGateway` (клиентские I2NP в gateway входящего туннеля) —
  сейчас в `TunnelParticipation` `InboundGateway` доставляет локально,
  а i2pd на `TunnelData` в gateway отвечает «not supported».

---

# Итерация 2026-12-07 (17): пул собственных туннелей (`TunnelPool`)

## Статус

Готово (не закоммичено): `src/tunnel_pool.rs` (около 1000 строк),
`tests/tunnel_pool.rs` (5 тестов), экспорт в `src/lib.rs`.
`cargo test --all-targets` зелёный, `cargo clippy --all-targets` чист.

## Что делает

- `TunnelPoolConfig` повторяет конструктор `TunnelPool` и
  `ClampVariance` (`TunnelPool.cpp:38-72`): хопы ≤ 8, туннели ≤ 16,
  `variance` не выводит `hops` за `1..=8`; `set_explicit_peers`
  укорачивает пути и оставляет по одному туннелю.
- Шов `TunnelPeerSelector` (`select_hop`/`find_peer`) отделяет пул от
  `NetDb`; в i2pd это `SelectNextHop`/`SelectExplicitPeers`.
- `create_tunnels` — не больше 3 build-запросов на направление,
  исходящие первыми (как `CreateTunnels`); исходящему нужен
  установленный входящий, reply идёт на его IBGW
  (`first_hop_tunnel_id` + `next_ident_hash`).
- `TunnelBuildRequest` — готовый I2NP `ShortTunnelBuild` + `first_hop`;
  транспорт и garlic остаются вызывающему.
- `handle_reply` адресуется по `reply_msg_id`; отказ/битый ответ —
  `Failed`, как `HandleTunnelBuildResponse == false`.
- Сроки: pending 30 с, жизнь 660 с, `Expiring` за 60 с до конца,
  пересоздание за 90 с (`due_for_recreation`), удаление в `expire`.
- `recreate` сохраняет путь и число записей build (`SetNumRecords`,
  `TunnelPool.cpp:798,869`); старый туннель помечается `recreated` и
  живёт до истечения (`Tunnel::Recreate`, `Tunnel.cpp:313-326`).
- `manage` = истечение → пересоздание → добор; `next_inbound`/
  `next_outbound` выбирают случайный установленный туннель;
  `established_inbound_leases` отдаёт пары gateway/tunnel_id для
  `LeaseSet`.

## Чего нет

- `TunnelTest`, `ProcessGarlicMessage`/`ProcessDeliveryStatus` —
  нужен garlic-destination и I2NP `TunnelTest`;
- latency/`IsSlow` и фильтрация far-end по транспортам: у нас пока нет
  профилей роутеров;
- нулевые туннели (`ZeroHopsTunnelConfig`) — `hops == 0` возвращает
  `None` с `debug!`;
- build через исходящий туннель (garlic): сейчас запрос отдаётся для
  прямой отправки первому хопу;
- интеграция с `Router`/`RouterContext`: следующий шаг — реализовать
  `TunnelPeerSelector` поверх `NetDb` и подключить `manage` к тику
  роутера, `ShortTunnelBuild`/`ShortTunnelBuildReply` — к
  `pool.handle_reply`.

## Тесты

`tests/tunnel_pool.rs`:

- `inbound_then_outbound_uses_established_inbound_lease`: 2+2
  туннеля, reply-путь outbound совпадает с лизом established inbound,
  выбор/исключение `next_*`, неизвестный `reply_msg_id`;
- `config_clamps_and_explicit_peers`: клампы 8/16 и variance,
  explicit peers и обратный порядок для inbound;
- `recreation_keeps_path_and_record_count`: 4 хопа → 5 записей,
  `manage` в 580 с пересоздаёт по тому же пути с тем же числом
  записей, повторно не пересоздаёт, старые умирают на 661 с;
- `pending_timeout_and_rejection`: 30-секундный таймаут и отказ хопа;
- `expiring_state_keeps_tunnel_selectable`: `Expiring` остаётся
  выбираемым до 660 с.

## Grep-выражения

```sh
grep -n "class TunnelPool" -A60 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/TunnelPool.h
grep -n "ClampVariance\|CreateTunnels (uint64_t\|CreateInboundTunnel\|CreateOutboundTunnel" -A35 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/TunnelPool.cpp
grep -n "void Tunnels::ManageInboundTunnels\|void Tunnels::ManageOutboundTunnels" -A55 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Tunnel.cpp
grep -rn "TunnelPool\|tunnel_pool" src tests
grep -n "fn next_inbound\|fn recreate\|fn create_tunnels" src/tunnel_pool.rs
```

## Остаётся

- `TunnelPeerSelector` поверх `NetDb` (`GetRandomRouter`-аналог:
  исключить prev/used, битые профили, перебрать fallback после
  неудачи) и подключение пула к `RouterContext`.
- Отправка build через исходящий туннель (garlic `WrapECIESX25519`).
- `TunnelTest` и обработка `DeliveryStatus` для пула.
- `LeaseSet` из `established_inbound_leases` (сейчас лизы только
  отдаются, публикация — отдельно).

---

# Итерация 2026-12-07 (18): «не улететь в бан» — проверки `SessionConfirmed`

## Откуда

В IRC `#dev` (2026-12-07) `orignal` перечислил, за что i2pd и Java
банят/перестают выбирать роутер: расхождение опубликованного адреса с
реальным, расхождение `s` в `RouterInfo` и в `SessionConfirmed`, старый
RI, флуд транзитных build-запросов (Java — короткий бан), Tor-адреса
(Java). Полный разбор и код-ссылки — `notes/ban-reasons.md`.

## Статус

Реализовано в `src/ntcp2_pool.rs`:
`check_session_confirmed_router_info` + `published_static_key_mismatch`,
вызов — в `run_listener` после `Ntcp2Session::accept` (ответчик, Bob):

1. подпись RI (`FullRouterInfo::verify`);
2. свежесть: не старше 90 минут (`NETDB_MIN_EXPIRATION_TIMEOUT`), не
   в будущем больше 2 минут (`NETDB_EXPIRATION_TIMEOUT_THRESHOLD`);
3. версия >= `NETDB_MIN_ALLOWED_VERSION` (0.9.57) или caps
   high-bandwidth;
4. NTCP2-адрес семейства соединения; published host == адрес источника
   (IPv6 сравнивается по /64, как временный адрес);
5. `s` == `remote_static_pub`; если адрес опубликован и `s` не сошёлся —
   `BanList::ban(peer_ip)` (`NTCP2.cpp:1114-1119`).

Тесты — `tests/ntcp2_pool.rs`: свежий RI, host mismatch (и допустимый
неопубликованный адрес), `s` mismatch + признак бана, старый/будущий
timestamp, старая версия с high-bandwidth и без, IPv6 /64. Live —
`tests/live_i2pd_ntcp2.rs` (зелёный на стенде 245).

Заодно приведён к i2pd разбор адресов RI (`RouterInfo.cpp:291-298,
369-403, 1351, 1387-1394`):
- NTCP2-адрес валиден и без `i` (так пишется неопубликованный);
- `published` для NTCP2 = наличие `i` при явных `host`/`port`, а не
  просто `host`+`port`;
- при сериализации `host`/`i` пишутся только у опубликованного NTCP2;
- `ntcp2_unpublished` больше не принимает IV: в wire-формате его нет.

Следствие для стенда: чтобы NTCP2-адрес был опубликован (с `i`, без
которого Alice не может собрать `SessionRequest`), в `ssu2.conf` добавлен
`nat = false`, `run-ssu2.sh` больше не передаёт `--nat`, а старый
`datadir/router.info` удалён один раз — иначе i2pd при старте
переиспользует сохранённый RI и не пересобирает адреса
(`RouterContext.cpp:1201-1215`).

## Grep-выражения

```sh
grep -n "check_session_confirmed_router_info\|published_static_key_mismatch" -B6 -A20 src/ntcp2_pool.rs
grep -n "SessionConfirmed is too old\|is from the future\|version is too old\|published host mismatch\|static key mismatch" -B6 -A8 src/ssu2_pool.rs
grep -n "has_i && host_is_public\|TransportStyle::Ntcp2 => has_s" -B6 -A8 src/router_info.rs
grep -n "NETDB_MIN_EXPIRATION_TIMEOUT\|NETDB_EXPIRATION_TIMEOUT_THRESHOLD\|NETDB_MIN_ALLOWED_VERSION" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.hpp
grep -n "Host mismatch\|Wrong static key\|eNTCP2Banned" -B8 -A6 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NTCP2.cpp
grep -n "AddBan\|IP_BAN_TIME" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Transports.h /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Transports.cpp
grep -rn "BanList\|is_banned" src tests
```

## Остаётся

- Пункт 6: «старый RI» (timestamp присланного RI старее, чем в netDb)
  при `profile.IsDuplicated()` → бан (`NTCP2.cpp:1078-1087`). Нужен
  доступ к netDb/профилям на уровне роутера: хелпер пула его не имеет.
- Проверить `RouterConfig`/`RouterContext`: публикуемый адрес должен
  совпадать с реальным внешним (NAT/UPnP), RI обновляться при смене
  IP (иначе п. 4 у собеседника срабатывает против нас).
- Убедиться, что при появлении отдельных ключей на транспорт `s` в RI
  остаётся тем же, что в рукопожатии (сейчас ключ один).

---

# Итерация 2026-12-08 (19): выбор хопов из netDb и запуск пула в роутере

## Откуда

`TunnelPool` (итерация 17) умел строить пути, но хопы приходили только
от тестовой подделки: шов `TunnelPeerSelector` никто не реализовывал
поверх настоящего `NetDb`, и `Router` не звал `TunnelPool::manage`.
Теперь есть `src/tunnel_peer_selector.rs` и тик роутера строит
собственные туннели.

## Что сделано

`NetDbPeerSelector` — порт `TunnelPool::SelectNextHop` +
`NetDb::GetRandomRouter` (`TunnelPool.cpp:574-600`,
`NetDb.cpp:1179-1260`):

- исключаются свой RI и `used`;
- `NetDb::is_reachable`, `!is_hidden`, `is_ecies` (ровно
  `EciesX25519Aead`, как `RouterInfo.h:261`);
- версия: обычный пул — >= 0.9.57; high-bandwidth — >= 0.9.62 и caps
  `O`/`P`/`X` (`NETDB_MIN_HIGH_BANDWIDTH_VERSION`);
- загрузка: `RouterInfo::is_high_congestion(client_tunnel, now_ms)`;
  для exploratory-пула средняя `D` допустима, `E` действует 15 минут
  от timestamp'а RI, `G` — всегда;
- `IsReachableFrom` в направлении пути (для входящего — развёрнуто,
  плюс непустые `reachable_transports` кандидата);
- `IsNAT2NATOnly`;
- endpoint — IPv4, для входящего ещё и published (`IsPublished(true)`).

Для этого в `RouterInfo` добавлены `is_v4`/`is_v6`/`is_published`/
`is_reachable_from`/`is_nat2nat_only`/`is_high_congestion`, а в
`FullRouterInfo` — `is_ecies`/`encryption_public_key`.

`TunnelPool` получил `next_manage_at`: создание/пересоздание не чаще
раза в `TUNNEL_POOL_MANAGE_INTERVAL` (+ до половины сверху,
`TunnelPool.cpp:481-494`), иначе pending-туннели не успевали
построиться. Истечение по-прежнему каждый тик.

`RouterContext`: `enable_tunnel_pool`/`tunnel_pool(_mut)`/
`manage_tunnels(now_secs, now_ms)`/`handle_tunnel_build_reply`.
`Router::tick` отправляет полученные build-запросы, при отсутствии
сессии дозванивается по RI из netDb; `ShortTunnelBuildReply`
разбирается по `msg_id` и отдаётся пулу.

Тесты: `tests/tunnel_peer_selector.rs` (9: версия, hidden, used,
endpoint/published, HB-порог, congestion, introducer-only SSU2,
find_peer), `tests/router_context.rs` (пул из netDb, пустой результат
без пула, неизвестный ответ), `tests/router.rs`
(`router_tick_sends_tunnel_builds`, неизвестный reply).

## Grep-выражения

```sh
grep -n "struct NetDbPeerSelector\|fn eligible\|fn select_hop" -A90 src/tunnel_peer_selector.rs
grep -n "fn is_v4\|fn is_published\|fn is_high_congestion\|fn is_nat2nat_only" -A18 src/router_info.rs
grep -n "fn enable_tunnel_pool\|fn manage_tunnels\|fn handle_tunnel_build_reply" -A35 src/router_context.rs
grep -n "fn manage_due\|next_manage_at" -B6 -A25 src/tunnel_pool.rs
grep -n "send_tunnel_build\|ShortTunnelBuildReply" -B6 -A25 src/router.rs
grep -n "GetRandomRouter\|SelectNextHop" -A60 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/TunnelPool.cpp
```

## Остаётся

- Профили (`IsBad`, `IsReal`, success rate) и `PeerOrdering`
  (`endpoint`-ротация) в селекторе: в i2pd они часть
  `GetRandomRouter`/`SelectNextHop`, у нас профили лежат в
  `src/profiling.rs`, но к netDb не подключены.
- Отправка build-запроса **через** свой исходящий туннель (garlic), а
  не напрямую первому хопу.
- `TunnelTest`, `Delivery::Tunnel`/`Delivery::Router`,
  `TunnelGateway`, публикация LeaseSet из пула.

---

# Итерация 2026-12-08 (20): доставка из туннелей и TunnelGateway

## Откуда

`TunnelData` уже доходил до конца: транзитный хоп пересылал, endpoint
собирал фрагменты, но `Delivery::Router`/`Delivery::Tunnel` в роутере
только логировались, `TunnelGateway` (type 19) вообще не разбирался, а
`TunnelData` для **своего** входящего туннеля не находил адресата:
`Router::handle_tunnel_data` смотрел только в `TunnelParticipation`
(чужие туннели), не в `TunnelPool`.

## Что делаем

По i2pd:

- `TunnelEndpoint::FlushI2NPMsgs` (`TunnelEndpoint.cpp:334-353`):
  - `Delivery::Local` → `HandleI2NPMessage` (локальная обработка);
  - `Delivery::Router` → `transports.SendMessage(hash, msg)`;
  - `Delivery::Tunnel` → `TunnelGateway{tunnel_id, msg}` роутеру `hash`;
  - `Router`/`Tunnel` допустимы только на **исходящем** туннеле
    (`!m_IsInbound`); из входящего — дроп (утечка).
- `Tunnels::HandleTunnelGatewayMsg` (`Tunnel.cpp:721-742`):
  `TunnelGateway` кладёт вложенный I2NP в gateway-буфер туннеля
  (`TransitTunnelGateway::SendTunnelDataMsg`, `TransitTunnel.cpp:88-96`)
  с доставкой `Local` и шлёт `TunnelData` следующему хопу.
- `Tunnels::Run` (`Tunnel.cpp:652-662`): `GetTunnel` ищет и свои
  входящие туннели, поэтому `InboundTunnel::HandleTunnelDataMsg`
  (`Tunnel.cpp:294-311`) снимает все слои и доставляет локально.
- `TransitTunnel::HandleTunnelDataMsg` для IBGW: «Incoming tunnel message
  is not supported» — gateway не принимает `TunnelData`.

У нас: `RouterContext::handle_tunnel_data` сначала пробует пул
(свой входящий), потом участие; новые
`TunnelDataHandling::{Inbound,OutboundEndpoint}` и
`TunnelGatewayAction`; `TunnelPool::handle_tunnel_data` с
`FragmentReassembler` на туннель; `Router::send_to_peer`
(дозвон по RI из netDb, как `Transports::SendMessage`);
`OutboundTunnel::wrap_blocks`/`wrap_block` для произвольной доставки.

Заодно закрыт разрыв из итерации 19: ответ на build-запрос
**входящего** туннеля приходит типом `ShortTunnelBuild` (последний хоп
не endpoint построения и пересылает тело создателю,
`Tunnels::HandleShortTunnelBuildMsg`, `Tunnel.cpp:744-763`).
`Router::handle_short_tunnel_build` теперь сначала ищет свой ожидающий
входящий по `msg_id` ([`RouterContext::handle_inbound_tunnel_build`]) и
только потом пытается принять запись как транзитный хоп. Раньше
входящий туннель пула не мог стать `Established` через роутер вообще,
а значит не строились и исходящие (им нужен reply-туннель).

## Grep-выражения

```sh
grep -n "enum TunnelDataHandling\|fn handle_tunnel_data\|fn handle_tunnel_gateway" -B8 -A40 src/router_context.rs
grep -n "enum TunnelGatewayAction\|fn handle_tunnel_gateway" -B8 -A45 src/tunnel_participating.rs
grep -n "fn handle_tunnel_data" -B10 -A35 src/tunnel_pool.rs
grep -n "fn send_to_peer\|fn handle_tunnel_data\|fn handle_tunnel_gateway\|Delivery::Tunnel" -B6 -A30 src/router.rs
grep -n "fn handle_inbound_tunnel_build\|fn handle_short_tunnel_build" -B8 -A30 src/router_context.rs src/router.rs
grep -n "fn wrap_blocks\|fn wrap_block\|fn wrap" -B6 -A30 src/outbound_tunnel.rs
grep -n "eDeliveryTypeTunnel\|eDeliveryTypeRouter\|HandleTunnelGatewayMsg" -B12 -A20 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/TunnelEndpoint.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Tunnel.cpp
```

## Остаётся

- Ответ на build-запрос endpoint'а сейчас уходит **напрямую**
  `ShortTunnelBuildReply` (так проходит тест), а i2pd оборачивает его в
  ECIES-garlic (`RGarlicKeyAndTag` из записи endpoint'а) и
  `TunnelGateway` к IBGW reply-туннеля
  (`TransitTunnel.cpp:463-489`). Для этого нужно: держать
  `RecordKeys.garlic` в `ParticipatingTunnel` и регистрировать тот же
  ключ/тег в `EciesGarlicDestination` создателя
  (`SubmitECIESx25519Key`, `RouterContext.cpp:1340-1358`) — сейчас
  `build_short_tunnel_request` выводит garlic-ключ, но никуда его не
  сохраняет.
- `TunnelTest`: тест-сообщение надо заворачивать в ECIES-garlic к своему
  destination (`TunnelPool.cpp:455-467`), у нас destination-слой ещё не
  готов.
- Отправка своего трафика в исходящий туннель (gateway-сторона
  destination'а) и публикация `LeaseSet` из пула.

---

# Итерация 2026-12-08 (21): ECIES-garlic для ответа на построение

## Откуда

После итерации 20 endpoint чужого исходящего туннеля отвечал создателю
`ShortTunnelBuildReply` **напрямую** (`Router::send_build_next`,
`BuildNext::Reply`). i2pd так не делает: ответ идёт через reply-туннель
создателя и завёрнут в одноразовый ECIES-garlic. Создатель (мы, для
своего исходящего пула) заранее регистрирует ключ/тег и может такой
ответ расшифровать.

## Что делаем

По i2pd:

- `TransitTunnel.cpp:463-489` (endpoint): `ShortTunnelBuildReply`
  оборачивается `WrapECIESX25519Message(replyMsg, ck + 32, tag)` и
  отправляется `CreateTunnelGatewayMsg(nextTunnelID, wrapped)` на
  `nextIdent` — IBGW reply-туннеля. Если IBGW локальный, сообщение
  кладётся в свой gateway-туннель (`GetTunnel(nextTunnelID)` +
  `SendTunnelDataMsg` + `FlushTunnelDataMsgs`).
- `Tunnel.cpp:133-146` (создатель): при прямой отправке build-запроса
  регистрирует garlic-ключ последнего хопа
  (`SubmitECIESx25519Key`, `m_ECIESx25519Tags`) — только если
  `lastHop->ident != lastHop->nextIdent`.
- `GarlicDestination::HandleECIESx25519TagMessage`
  (`Garlic.cpp:560-574`): тег ищется **до** ratchet/`Noise_N`;
  `SymmetricKeyTagSet::HandleNextMessage`
  (`ECIESX25519AEADRatchetSession.cpp:144-178`) снимает
  `AEAD(key, nonce = 0, AD = tag)` и берёт первый clove (padding
  игнорирует).
- `TunnelConfig.cpp:131` / `ShortECIESTunnelHopConfig::GetGarlicKey`:
  `tag` — первые 8 байт `ck` после `RGarlicKeyAndTag`, ключ — `ck + 32`;
  у нас это уже считает
  `derive_record_keys` (`RecordKeys::garlic`), но создатель его терял.

У нас: `TunnelBuildRequest.garlic`, `BuildNext::Reply.garlic`,
`RouterContext::{submit_garlic_reply_keys, tag_keys,
wrap_symmetric_garlic}` (padding 0..15 до 956 байт, как
`CreateGarlicPayload`), `unwrap_symmetric_message` (+ `symmetric_tag`,
`wrap_symmetric_blocks`) в `ecies_ratchet`, `Router::send_build_next`
заворачивает ответ в garlic + `TunnelGateway`,
`Router::send_tunnel_build` регистрирует ключ. Тем же
`wrap_symmetric_garlic` теперь паддится и зашифрованный ответ на
`DatabaseLookup` (`wrap_encrypted_lookup_reply`), раньше он шёл без
padding'а.

## Grep-выражения

```sh
grep -n "fn send_build_next\|fn send_tunnel_build\|fn deliver_own_build_reply" -B8 -A45 src/router.rs
grep -n "fn submit_garlic_reply_keys\|tag_keys\|fn unwrap_tag_garlic\|fn handle_router_garlic" -B8 -A40 src/router_context.rs
grep -n "fn unwrap_symmetric_message\|fn symmetric_tag\|fn wrap_symmetric_blocks" -B8 -A35 src/ecies_ratchet.rs
grep -n "struct GarlicReplyKeys\|fn tag_u64" -B6 -A20 src/tunnel_build_crypto.rs
grep -n "garlic" -B4 -A8 src/tunnel_pool.rs src/tunnel_participating.rs
grep -n "WrapECIESX25519Message\|SubmitECIESx25519Key\|HandleECIESx25519TagMessage\|HandleNextMessage" -B12 -A25 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/TransitTunnel.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Garlic.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/ECIESX25519AEADRatchetSession.cpp
```

## Остаётся

- Одноразовые garlic-ключи не истекают: если ответ на build не пришёл,
  запись в `RouterContext::tag_keys` остаётся навсегда. В i2pd они тонут
  в `m_ECIESx25519Tags` без срока; нужен лимит/таймаут (TODO).
- Живой interop garlic-ответа на build не проверить на стенде из одного
  i2pd: для 1-хопового туннеля endpoint и IBGW reply-туннеля — один и
  тот же роутер, и по `Tunnel.cpp:133-146` garlic не используется
  (`lastHop->ident == lastHop->nextIdent`). Нужны два удалённых роутера;
  пока путь покрыт только unit/`tests/router*`.
- Остальное из итерации 20 (`TunnelTest`, свой трафик, `LeaseSet` пула).

---

# Итерация 2026-12-08 (22): TunnelTest — проверка своих туннелей

## Откуда

Пул строит туннели и принимает build-ответы, но не проверяет их живыми
сообщениями и не знает задержку. i2pd раз в
`TUNNEL_POOL_MANAGE_INTERVAL` (10 с) гоняет `TunnelTest` из своего
исходящего в свой входящий: тест заворачивается в одноразовый
ECIES-garlic на ключ своего роутера (`SubmitECIESx25519Key`), OBEP
исходящего отдаёт его `Delivery::Tunnel` на IBGW входящего, а
получатель считает задержку и восстанавливает `TestFailed`-туннели.
Это же даёт первый код, который реально шлёт что-то **через свой
исходящий туннель** (`OutboundTunnel::wrap_blocks` + `TunnelData`
первому хопу) — задел для своего трафика.

## Что делаем

По i2pd:

- `I2NPProtocol.cpp:105-114`, `I2NPProtocol.h:52-55`: тело 12 байт —
  `msg_id: u32` + `timestamp: u64` (монотонные микросекунды). У нас уже
  есть `TunnelTestBody` (`tunnel_messages.rs`), менять нечего.
- `TunnelPool.cpp:416-478` (`TestTunnels`, новые тесты): пары
  «установленный исходящий + установленный входящий» после shuffle,
  zip; на пару — случайный `msg_id`, случайные key/tag,
  `SubmitECIESx25519Key`, `WrapECIESX25519Message`, затем
  `outbound->SendTunnelDataMsgTo(inbound->GetNextIdentHash(),
  inbound->GetNextTunnelID(), msg)`. `GetNextIdentHash/TunnelID`
  (`TunnelConfig.h:130-145`) — первый хоп входящего, то есть ровно наш
  [`InboundLease`].
- `TunnelPool.cpp:342-370` (`TestTunnels`, старые тесты): всё, что не
  подтвердилось до следующего manage, считается провалом: сначала
  `TestFailed` (из `Established`), со второго раза — `Failed` с
  удалением туннеля (кроме последнего).
- `TunnelPool.cpp:512-572` (`ProcessTunnelTest`): по `msg_id` находим
  тест, `dlt = now_us - timestamp`, `Established` + latency-EMA
  (`Tunnel.h:119-125`: `(old + us) >> 1`), доля по числу хопов.
- `Tunnel.cpp:344-380` (`CreateTunnelMessageBlock`): блок
  `Delivery::Tunnel { hash, tunnel_id }`.

У нас: `TunnelState::TestFailed`, `TunnelPool::{tests, test_tunnels,
process_tunnel_test, wrap_outbound_block}`, `TunnelManageResult.tests`
/ `transmits`, `RouterContext::manage_tunnels` заворачивает тест в
garlic (`wrap_symmetric_garlic`) и отдаёт `TunnelTransmit`,
`Router::tick` их отправляет, `Router::handle_message` принимает
`TunnelTest` (тип 231).

## Grep-выражения

```sh
grep -n "enum TunnelState\|struct TunnelManageResult\|fn manage\|fn test_tunnels\|fn process_tunnel_test\|fn wrap_outbound_block\|latency" -B6 -A40 src/tunnel_pool.rs
grep -n "fn manage_tunnels\|fn handle_tunnel_test\|fn wrap_symmetric_garlic" -B8 -A40 src/router_context.rs
grep -n "TunnelTest" -B6 -A20 src/router.rs src/tunnel_messages.rs
grep -n "TestTunnels\|ProcessTunnelTest\|CreateTunnelTestMsg\|AddLatencySample" -B10 -A40 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/TunnelPool.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/I2NPProtocol.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/I2NPProtocol.h /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Tunnel.h
```

## Сделано (2026-12-08)

- `TunnelState::TestFailed`; у пула `tests` (`msg_id` → пара
  outbound/inbound), `latency_us` у обоих видов.
- `TunnelPool::{test_tunnels, process_tunnel_test, wrap_outbound_block,
  latency_us}`; `manage` после `create_tunnels` зовёт `test_tunnels`
  (порядок `ManageTunnels`), провал первого теста — `TestFailed`,
  второго — удаление кроме последнего.
- `TunnelManageResult.{failed, tests, transmits}`; `TunnelTest` несёт
  `InboundLease` IBGW входящего.
- `RouterContext::manage_tunnels` заворачивает тест в `TunnelData` +
  одноразовый garlic (`GarlicReplyKeys` в `tag_keys`), `Router::tick`
  отправляет `transmits`, `Router::handle_message` принимает
  `TunnelTest` и зовёт `process_tunnel_test`.
- Тесты: полный путь `manage → TunnelData → garlic по тегу →
  process` с проверкой задержки (tests/router_context.rs), измерение
  latency/`TestFailed` в пуле (tests/tunnel_pool.rs), неизвестный
  `TunnelTest` не уходит в observer (tests/router.rs).

## Остаётся

- `SetLeaseSetUpdated` при провале/успехе теста: у нас пока нет
  публикации `LeaseSet` из пула (следующая итерация).
- Таймаут теста — только «до следующего manage» (как в i2pd).
- i2pd при провале последнего туннеля создаёт замену сразу в
  `TestTunnels`; у нас замена появится на следующем `manage`
  (до 10-15 с). Эскалация `TestFailed → Failed` в i2pd достижима
  только если у туннеля окажется второй неподтверждённый тест; сейчас
  недостижима и у нас, и там.
- Живой прогон тестов не делает: демо не включает пул, а для
  настоящего `TunnelTest` нужен установленный свой туннель с чужим
  хопом; путь покрыт unit-тестами.
- Остальное из итерации 21/20 (`tag_keys` без срока, свой трафик,
  `LeaseSet` пула).

# Итерация 2026-12-08 (23): публикация LeaseSet из пула

## Откуда

Пул умеет строить/проверять туннели, но ими никто не пользуется: у
роутера нет ни своего destination'а, ни опубликованного `LeaseSet2`,
поэтому входящие туннели остаются «пустыми». В i2pd это делает
`LeaseSetDestination` (`Destination.cpp`): собирает `LocalLeaseSet2` из
`GetNumInboundTunnels() + 2` установленных входящих, заворачивает
`DatabaseStore(ls, replyToken, replyTunnel)` в роутерный garlic
(`WrapECIESX25519MessageForRouter`) и шлёт `Delivery::Router` в
ближайший флудфилл через свой исходящий туннель; подтверждение —
`DeliveryStatus` с `replyToken`, иначе повтор.

## Что делаем

По i2pd:

- `Destination.cpp:283-294` (`UpdateLeaseSet`): `CreateNewLeaseSet`
  зовётся при изменении/истечении своих туннелей (`SetLeaseSetUpdated`,
  `TunnelPool.cpp:163,346`).
- `Destination.cpp:1633-1668` (`CreateNewLeaseSet`): берём
  `GetNumInboundTunnels() + 2` лиз (не больше `MAX_NUM_LEASES`),
  `published timestamp` строго больше предыдущего.
- `LeaseSet.cpp:877-965` (`LocalLeaseSet2`): `endDate = created +
  TUNNEL_EXPIRATION_TIMEOUT - TUNNEL_EXPIRATION_THRESHOLD`,
  `expires = max(endDate) - published`.
- `Destination.cpp:660-760` (`Publish`): не публиковать, пока висит
  `replyToken`; не чаще `PUBLISH_MIN_INTERVAL` (20 с); флудфилл —
  `NetDb::GetClosestFloodfill(lsHash)` с исключениями; таймаут
  подтверждения `PUBLISH_CONFIRMATION_TIMEOUT` (1400 мс) + latency
  туннелей (или 250 мс на хоп); нет флудфилла/туннеля —
  `SchedulePublishRetry` (11.2 с).
- `Destination.cpp:628-650`, `763-780`: `DeliveryStatus` совпал по
  токену → токен снят, `m_ExcludedFloodfills.clear()`; таймер истёк →
  токен снят и `Publish` снова.
- `I2NPProtocol.cpp:247-321` (`CreateDatabaseStoreMsg(leaseSet,
  replyToken, replyTunnel)`): `reply instruction` = `tunnelID(4 BE) ||
  gateway(32)` на лиз нашего входящего.
- `ECIESX25519AEADRatchetSession.cpp:1447-1560`
  (`CreateGarlicPayload` + `WrapECIESX25519MessageForRouter`):
  `DateTime` (type 0, size 4) + clove (type 11) + padding,
  `aepk(32) || AEAD`, `Noise_N` на router encryption key.
- `NetDb.cpp:1322` (`GetClosestFloodfill`): ключ маршрутизации —
  `CreateRoutingKey(lsHash, date)`.

У нас: новый `src/local_destination.rs` (состояние публикации без
I/O), `DatabaseStore::new_lease_set_typed_with_reply`,
`InboundLease.created_at`, `RouterContext::{wrap_router_garlic,
manage_lease_sets, confirm_lease_set_publish}`, вызов из
`Router::tick`/`confirm_delivery_status`.

## Grep-выражения

```sh
grep -n "struct LocalDestination\|fn update_lease_set\|fn begin_publish\|fn due\|fn handle_timeout\|fn confirm_publish\|fn schedule_retry\|fn publish_timeout_ms\|fn lease_set_routing_key" -B4 -A40 src/local_destination.rs
grep -n "fn wrap_router_garlic\|fn manage_lease_sets\|fn publish_lease_set\|fn confirm_lease_set_publish\|fn enable_local_destination" -B6 -A60 src/router_context.rs
grep -n "new_lease_set_typed_with_reply" -B4 -A40 src/database_store.rs
grep -n "created_at\|fn inbound_lease\|fn num_hops\|fn established_inbound_leases" -B4 -A20 src/tunnel_pool.rs
grep -n "manage_lease_sets\|confirm_lease_set_publish\|publish_reply_token" -B6 -A20 src/router.rs
grep -n "LeaseSetDestination::Publish\|HandlePublishConfirmationTimer\|CreateNewLeaseSet\|LocalLeaseSet2\|CreateDatabaseStoreMsg\|WrapECIESX25519MessageForRouter" -B10 -A40 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Destination.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/LeaseSet.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/I2NPProtocol.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/ECIESX25519AEADRatchetSession.cpp
```

## Сделано (2026-12-08)

- `src/local_destination.rs`: `LocalDestination` (ключи, текущий LS2,
  `published_timestamp`, `reply_token`/дедлайн, `last_submission_ms`,
  `retry_at_ms`, `excluded`, `needs_publish`), `update_lease_set`,
  `due`, `begin_publish`, `note_sent`/`abort_publish`,
  `confirm_publish`, `handle_timeout`, `schedule_retry`,
  `publish_timeout_ms`, `lease_set_lease_count`,
  `lease_set_routing_key`; константы `LEASESET_PUBLISH_*` и
  `LEASESET_HIGH_LATENCY_PER_HOP_US`.
- `InboundLease.created_at` (+`to_lease(now_s)`, отбрасывает лизы за
  порогом истечения); `TunnelPool::inbound_lease` и `num_hops` стали
  публичными.
- `DatabaseStore::new_lease_set_typed_with_reply` (reply token +
  instruction); `new_lease_set_typed` теперь делегирует в него.
- `RouterContext::wrap_router_garlic` (Noise_N + DateTime + clove +
  padding 900); общий `garlic_padding` для 956/900.
- `RouterContext::{enable_local_destination, local_destination(_mut),
  manage_lease_sets, publish_lease_set, confirm_lease_set_publish}`;
  `Router::tick` отправляет `TunnelTransmit` публикации,
  `confirm_delivery_status` сначала сверяет токен LS,
  `Router::tick` — только при включённом destination'е.
- Тесты `tests/local_destination.rs` (LS2 из лиз, монотонный
  `published`, отсев старых лиз, жизненный цикл публикации,
  таймаут/повтор, таймаут по latency/хопам, исключения) и
  `tests/router_context.rs` (`wrap_router_garlic` → blocks с
  DateTime/clove/padding; полный путь `manage_lease_sets` →
  `TunnelData` → слои → `Delivery::Router` → garlic → `DatabaseStore`
  с reply-token/инструкцией на лиз своего входящего → подтверждение
  `DeliveryStatus`).
- Живая проверка на стенде: `tests/live_i2pd_i2np.rs` теперь после
  `DeliveryStatus` кладёт в роутерный garlic «маркерный»
  `DatabaseStore` с `reply_token` и ждёт `DeliveryStatus` на него.
  i2pd расшифровывает наш garlic (`Garlic: Block type 0` →
  `Datetime`, `Block type 11` → clove, `Block type 254` →
  `Padding`), кладёт RI (`NetDb: RouterInfo added`) и подтверждает
  (`NTCP2: Sent length 55`). `DatabaseLookup` для этой проверки не
  годится: не-флудфилл молча дропает его
  (`I2NPProtocol.cpp:492-495`), поэтому ответа нет.

## Остаётся

- Полная живая публикация LS: нужен стенд-флудфилл с `transit`
  (`notransit = false`), иначе наши входящие/исходящие туннели через
  него не строятся, флудфиллов в netDb нет, а `Publish` уходит в
  `SchedulePublishRetry`. Пока подтверждён только garlic на живом
  i2pd.
- `Publish` в i2pd при отсутствии совместимых туннелей пробует
  **следующий** флудфилл (`Destination.cpp:695-730`); у нас —
  `SchedulePublishRetry` после первого же отказа.
- Нет `PublishVerificationTimer`/`RequestLeaseSet` (проверка, что LS
  жив у флудфилла) и periodic re-publish — публикуем только при смене
  набора лиз и на повторе по таймауту.
- Destination-слой принимает только `LeaseSet`-публикацию: входящие
  `Data`/garlic для destination'а (кроме `TunnelData` в туннель) — не
  разбираются.
- `InboundLease`/`created_at` не подтягивают `TunnelPool::SetLeaseSetUpdated`
  отдельным событием: пересборка идёт в `manage_lease_sets` по факту
  изменения набора лиз (эквивалентно, но без `post`).
- Прежние хвосты: `tag_keys` без срока жизни, `TunnelTest` раз в
  manage, периодическая проверка публикации LS.

# Итерация 2026-12-08 (24): сеть i2pd в netns и соединение по требованию

## Откуда

Одиночный стенд i2pd — не флудфилл и не знает других роутеров, поэтому
публикация RI/`LeaseSet2`, выбор флудфилла и транзит на нём не
проверяются. Сделана rootless-лаборатория `run_netns_lab.sh`
(идея — yggdrasil `misc/run-schannel-netns`, `misc/run-twolink-test`):
N i2pd в отдельных network namespace, veth+bridge `10.66.0.0/24`,
часть узлов — флудфиллы, `tc netem` на линках, засев netDb RI соседей
в два этапа. Разбор — `notes/netns-lab.md`.

Лаборатория сразу показала пробел: когда i2pd присылает нам
`ShortTunnelBuild`/`TunnelData`, следующий хоп может быть ещё не
подключён, и `Router::send` падает с `ssu2 pool: no session for peer`.
В i2pd `Transports::PostMessages` (`Transports.cpp:497-540`) в этом
случае заводит `Peer` и звонит по RI из netDb.

## Сделано (2026-12-09)

- `Router::send_to_peer` — аналог `Transports::PostMessages`
  (`Transports.cpp:497-540`): себе не звоним, нет RI в netDb →
  `request_router` и дроп, недостижимому/старому
  (`NETDB_MIN_ALLOWED_VERSION`, `is_high_bandwidth`) не звоним,
  иначе `dial` и `send`.
- Через `send_to_peer` идут транзит (`TunnelData::Forward`,
  `TunnelGateway::Forward`, `send_build_next`,
  `deliver_own_build_reply`), тиковые отправки (`TunnelTest`,
  публикация LS2, `DatabaseLookup`, публикация RI, flood
  `DatabaseStore`). Ответы `DeliveryStatus`/`DatabaseLookup` пока
  остаются на `send_via(kind)`: сессия для них обычно уже есть —
  расхождение с i2pd помечено в коде (`// TODO(send-to-peer)`).
- `TransportEvent::RouterInfo`/`PoolEvent::RouterInfo`: `from` —
  identity **самого RI**, а не сессии. В data-фазе блок может нести RI
  третьей стороны (RI Charlie в `PeerTest` msg 2/3), и i2pd кладёт его
  в netDb под его собственным хешем (`SSU2Session.cpp:2009-2039`,
  `NTCP2.cpp:1331-1352`). До фикса `store_router_info` собирал
  `DatabaseStore` с ключом сессии и получал
  `DatabaseStore key != RI ident_hash`.
- Лаборатория: `./run_netns_lab.sh up --nodes 3 --floodfills 1,2
  --settle 60 --uu --uu-secs 180 --run 60 ...` — `no session for peer`
  больше не встречается, `PeerTest` подписывается
  (`Ssu2Local::with_private_keys`), `DatabaseStore key !=` — 0.
- Тесты `tests/router.rs`: `peer_ri(version, with_address)` и
  дозвон/пропуски (нет RI → поиск, недостижим, старая версия, себе).
  `tests/ssu2_pool.rs`/`tests/ntcp2_pool.rs` — прежние ожидания
  `from == ident` сохраняются (для своего RI это тот же хеш).
- Заодно убрана флаки `manage_lease_sets_publishes_through_own_outbound`:
  флудфилл попадал в выбор хопа, а `TestHop` есть только у фейковых
  хопов — теперь RI флудфилла кладётся в netDb после установления
  туннелей.

## Grep-выражения

```sh
grep -n "fn send_to_peer" -B8 -A60 src/router.rs
grep -n "send_to_peer(" src/router.rs
grep -n "no session for peer" -B10 -A10 src/ssu2_pool.rs src/ntcp2_pool.rs
grep -n "Ssu2Event::RouterInfo\|PoolEvent::RouterInfo" -B12 -A8 src/ssu2_pool.rs src/ntcp2_pool.rs
grep -n "Transports::PostMessages\|Transports::SendMessages" -A60 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Transports.cpp
grep -n "HandleRouterInfo" -A35 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp
grep -n "eNTCP2BlkRouterInfo" -A25 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NTCP2.cpp
```

# Итерация 2026-12-09 (25): Data destination'а — приём и отправка

## Откуда

Цель из `WANTS.txt`/AGENTS: `Router::tcp_stream`/`tcp_bind_inapp`/
`tcp_bind_os` и UDP.
Первый шаг — плоскость данных destination'а: I2NP `Data` внутри
ECIES-garlic, порты и протокол из gzip-заголовка
(`ClientDestination::HandleDataMessage`, `Destination.cpp:1279-1313`).
Streaming-движок и API сессий — следующие итерации, но без этой
плоскости им некуда отправлять.

## Что делать

- `EciesGarlicClove::wrap_destination(msg, dest)` — клов с delivery
  `Destination(dest)` (i2pd `CreateGarlicClove(..., true)`,
  `Garlic.cpp:295-305`).
- `streaming::wrap_data_message_protocol`: обобщить gzip-обёртку на
  произвольный protocol (`6` streaming, `17/18/19/20` datagram/raw).
- `RouterContext::send_to_destination(dest, from_port, to_port,
  protocol, payload, now_ms) -> Option<DestinationTransmit>`:
  LeaseSet2 из LSDB → identity-ключ → `EciesGarlicClove` `Data` →
  при новой ECIES-сессии приложить свой `DatabaseStore` LS2 →
  `EciesGarlicDestination::send_blocks` → `GarlicBody`; выбрать живую
  лизу и вернуть `TunnelGateway` для `Router::send_to_peer`.
- Приём: в `process_clove` delivery `Destination(наш)`/`Local` →
  `process_local_clove` → `Data` → `unwrap_data_message` →
  очередь `DestinationData { from_static, msg_id, ports, protocol,
  payload }`; `take_destination_data()`.
- `Router::send_data_message`/`take_destination_data` — тонкая
  обёртка, отправка через `send_to_peer`.
- Тест в `tests/router_context.rs`: два контекста, LS2 B в LSDB A,
  A→B garlic, B видит `DestinationData` с payload и адресом A.
- Ограничение: LS неизвестного destination'а пока не ищем
  (`DatabaseLookup` за LeaseSet) — отдельная итерация.

## Grep-выражения

```sh
grep -n "wrap_data_message\|unwrap_data_message\|PROTOCOL_TYPE" src/streaming.rs
grep -n "EciesDelivery::Destination\|process_local_clove\|process_clove" src/router_context.rs
grep -n "send_blocks\|HandleResult\|has_session" src/ecies_destination.rs
grep -n "ClientDestination::HandleDataMessage" -A35 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Destination.cpp
grep -n "CreateGarlicClove" -A25 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Garlic.cpp
grep -n "StreamingDestination::CreateDataMessage" -A30 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
grep -n "enum StoreType" -A15 src/database_store.rs
```

## Статус

Сделано (2026-12-09). Что появилось:

- `streaming::wrap_data_message_protocol` + константы
  `PROTOCOL_TYPE_{STREAMING,DATAGRAM,RAW,DATAGRAM2,DATAGRAM3}`;
  `wrap_data_message` остался обёрткой над streaming.
- `EciesGarlicClove::wrap_destination` — delivery `Destination(dest)`.
- `RouterContext::destination_ecies` — **отдельное** ECIES-окружение на
  ключ destination'а (`enable_local_destination` теперь `Result<()>`),
  а не на router identity. `handle_garlic` пробует его первым, затем
  router identity; для NSR destination'а прикладывается свой LS2
  (`own_lease_set_clove`).
- `DestinationData` + `take_destination_data`; `process_clove` с
  `from_static` и фильтром `Destination(наш IdentHash)`; ветка `Data`
  в `process_local_clove`.
- `DestinationTransmit`, `build_destination_garlic`,
  `send_to_destination`, `wrap_destination_transmit`; LS2 получателя
  берётся из LSDB, ключ — `EciesX25519Aead`, лизa — случайная живая.
- `Router::send_data_message` / `Router::take_destination_data`.
- `tests/router_context.rs`: NS+Data+LS2 roundtrip, повторная отправка
  в established-сессию (без NSR), чужой `Destination` не попадает в
  очередь.

Осталось (следующие итерации):

- streaming-движок (`Stream`/`StreamingDestination`, SYN/ACK/окно) и
  `Router::tcp_stream`/`tcp_bind_inapp`/`tcp_bind_os` из `WANTS.txt`;
- datagram/raw — API и выбор repliable vs raw;
- поиск `LeaseSet2` неизвестного destination'а (`DatabaseLookup`,
  `Destination.cpp:786-830`) — сейчас `build_destination_garlic`
  возвращает `Ok(None)`;
- `DeliveryStatus`-подтверждение приложенного LS2
  (`TODO(destination-lease-attach)`): сейчас LS2 прикладывается только
  к новой сессии/NSR и не переотправляется;
- ключи destination'а: сейчас эфемерные на процесс, файл с постоянным
  b32 — отдельный шаг (`local_destination.rs` — ориентир).

## Grep-выражения следующей итерации

```sh
grep -n "build_destination_garlic\|send_to_destination\|take_destination_data" src/router_context.rs src/router.rs
grep -n "destination_ecies\|own_lease_set_clove" src/router_context.rs
grep -n "struct Stream\b\|class Stream" -A80 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.h
grep -n "Stream::Stream\|Stream::SendPackets\|Stream::HandleNextPacket" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
grep -n "StreamingDestination::AcceptStream\|AcceptOnce" -A25 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
grep -n "GetClosestFloodfill\|DatabaseLookup.*LeaseSet" src/router_context.rs src/netdb_requests.rs
grep -n "HandleDatabaseLookup.*LeaseSet\|FindLeaseSet" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Destination.cpp
```

## Итерация 26 — streaming-движок

Цель: протокол поверх `Data`-плоскости из итерации 25 — SYN/SYNACK,
данные, ACK/NACK, повторы, CLOSE. Без congestion control i2pd и без
привязки к `Router` (это следующие шаги).

Сделано (2026-12-09), `src/stream.rs`:

- `Stream`: состояния `New/Open/Closing/Closed/Reset/Terminated`,
  `sendStreamID`/`receiveStreamID`, `seqn` (SYN = 0, data с 1),
  out-of-order буфер до `window*3`, окно неподтверждённых
  (`INITIAL_WINDOW = 10`), RTO и до `MAX_RESEND_ATTEMPTS` повторов.
- SYN как в `Stream::SendBuffer` (`Streaming.cpp:1120-1200`): флаги
  `SYNCHRONIZE|FROM_INCLUDED|MAX_PACKET_SIZE_INCLUDED`, опции
  identity (без подписи — i2pd тогда сам ставит `m_DontSign`) + MTU;
  входящий поток строится из SYN и отвечает симметричным SYN, его
  `sendStreamID` = `receiveStreamID` из SYN (`Streaming.cpp:227`).
- ACK: plain-пакет с `seqn = 0`, `ackThrough` + NACK'и по дыркам
  (`SendQuickAck`, `Streaming.cpp:1228-1400`); ACK не порождает ACK.
- `CLOSE`/`RESET`; локальный `close()` шлёт FIN только после очереди и
  подтверждения окна; полученный CLOSE подтверждается своим CLOSE.
- `StreamDatagram` несёт готовый wire-пакет, `remote`, `from_port`
  (наш порт) и `to_port` (чужой) — ровно то, что нужно
  `build_destination_garlic`.
- `StreamManager` — аналог `StreamingDestination`: `listen(port)`,
  `connect(remote, local, remote)`, `accept()`, диспетчеризация по
  `sendStreamID` (SYN с нулём создаёт поток), `write/read`,
  `take_received`, `close/remove`, `poll(now)`.

Тесты `tests/stream.rs`:

- менеджер ↔ менеджер: handshake, данные в обе стороны, ACK, CLOSE;
- потеря первого Data → повтор через RTO (байты те же);
- два `RouterContext`-флудфилла: полный путь через ECIES-garlic,
  `Data`-конверт, порты 777→4242 и обратно, CLOSE.

Осталось:

- `RouterContext`: поле `StreamManager`, `stream_listen/connect/write/
  read/accept`, `manage_streams(now)` → `build_destination_garlic` +
  `wrap_destination_transmit` (аналог `Stream::SendPackets`);
- `Router`: async `tcp_stream`/`tcp_bind_inapp`/`tcp_bind_os` из
  `WANTS.txt`, reader/writer-половины, резолвинг b32 (`base32.rs`);
  `tcp_bind_os` — принятый I2P-поток форвардится в OS TCP-сокет
  (`ncat -lvkp`), `tcp_bind_inapp` — callback в приложении;
- live-тест с i2pd: наш SYN/Data против `StreamingDestination`
  (проверить, что i2pd принимает SYN без подписи и находит LS2 из
  приложенного `DatabaseStore`-клова);
- congestion control, RTT/EWMA, delayed ACK, choke-флаги — по мере
  надобности; сейчас окно фиксированное.

## Grep-выражения следующей итерации

```sh
grep -n "struct Stream\b\|StreamManager\|pub fn poll" src/stream.rs
grep -n "stream::\|StreamManager\|stream_listen\|manage_streams" src/router_context.rs src/router.rs
grep -n "ClientDestination::HandleDataMessage\|StreamingDestination::HandleNextPacket" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Destination.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
grep -n "Stream::SendPackets" -A70 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
grep -n "CreateNewOutgoingStream\|AcceptStream\|AcceptOnce" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
grep -n "pub fn decode\|from_b32\|b32" src/base32.rs
```

# Итерация 2026-12-09 (27): streaming в RouterContext, уточнённое WANTS

## Откуда

Пользователь обновил `WANTS.txt`: вместо одного `tcp_bind_lambda` три
формы — `tcp_stream(b32)`, `tcp_bind_inapp(port, cb)` и
`tcp_bind_os(host, port)`. «Снаружи» — это не `TcpListener` для
внешних I2P-клиентов, а форвард принятого I2P-потока в OS-сокет:

```
[ncat 127.0.0.1:3333] -> [i2pd] -> (I2P) -> [uu-i2p] -> [ncat -lvkp 4444]
```

Первым шагом — встроить движок итерации 26 в `RouterContext`, чтобы
им можно было пользоваться и из `Router`, и из тестов без ручной
склейки garlic.

## Сделано

- `RouterContext::stream_manager: Option<StreamManager>` и
  `enable_streaming(config)` поверх `enable_local_destination`.
- `Data` с `PROTOCOL_TYPE_STREAMING` при включённом streaming уходит
  в движок, остальные протоколы — по-прежнему в
  `take_destination_data` (`ClientDestination::HandleDataMessage`,
  `Destination.cpp:1279-1325`).
- `RouterContext::manage_streams(now)` — `Stream::SendPackets` +
  `WrapSingleMessage`: `StreamDatagram` -> `DestinationTransmit`.
  Пакеты без `LeaseSet2` получателя теряются (поиск LS — отдельный
  шаг).
- `Router::tick` -> `send_stream_packets`: `wrap_destination_transmit`
  + `send_to_peer` первым хопам, ошибки логируются.
- Обёртки `stream_listen/connect/accept/write/read/take_received/
  close/status/available/remove` — без ручного доступа к менеджеру.
- `tests/stream.rs::context_streams_handshake_data_and_protocol_dispatch`:
  handshake, данные в обе стороны и CLOSE через два `RouterContext`
  с настоящим ECIES-garlic; отдельно проверено, что DATAGRAM при
  включённом streaming остаётся в `take_destination_data`.

## Осталось (итерация 28+)

- async API `Router`: `tcp_stream` (b32 -> `IdentHash`, ожидание
  `LeaseSet2` в LSDB), `tcp_bind_inapp(port, callback)`,
  `tcp_bind_os(host, port)`.
- Сессии: раздельные reader/writer-половины; мост между циклом
  роутера и приложением (каналы команд/событий), `run_until` должен
  просыпаться на команды потоков и на таймер ACK/RTO (~100 мс).
- `tcp_bind_os`: `tokio::net::TcpStream` к OS-слушателю, двусторонний
  relay, закрытие/таймауты; streaming-порт брать из `port`.
- UDP: те же три формы (`datagram_stream`-подобные имена), выбор
  repliable/raw.
- Live-тест с i2pd: i2pd как клиент (`ncat -> i2pd -> I2P -> uu-i2p`)
  и как сервер (наш `tcp_stream` к b32 i2pd).

## Grep-выражения следующей итерации

```sh
grep -n "enable_streaming\|manage_streams\|stream_listen\|stream_accept" src/router_context.rs
grep -n "send_stream_packets" -A40 src/router.rs
grep -n "pub async fn run_until" -A60 src/router.rs
grep -rn "TcpStream\|TcpListener" src examples tests | head
grep -n "pub fn decode\|from_b32\|to_base32" src/base32.rs
grep -n "StreamingDestination::Start\|SetAcceptor\|AcceptOnce" -A40 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
grep -n "CreateNewOutgoingStream\|Stream::SendPackets" -A70 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
```

# Итерация 2026-12-09 (28): план — постквантовые варианты (SSU2 v3/4, NTCP2 v3/4/5, ML-KEM у destination'ов)

## Почему

Мы умеем только `v2`. i2pd с `OPENSSL_PQ` (наша эталонная сборка
3.0.0-253) по умолчанию объявляет `ssu2.version = 4` и
`ntcp2.version = 4`, а `v2` держит для совместимости
(`Config.cpp:346-366`). В живом netDb (стенд
`~/.local/opt/i2pd-reseed`) у большинства адресов в RI уже стоит
`pq=4`. Без PQ наш роутер — гость второго сорта: соединяется только с
теми, кто согласен на v2, и не может открыть garlic к destination'ам,
которые перешли на ML-KEM-ключ.

## Форматы (эталон i2pd)

**RI.** PQ — не отдельный ключ, а опция адреса `pq=N`; `s=` остаётся
32-байтным X25519. Парсинг: `RouterInfo.cpp:318-330` (SSU2 — 3..4,
NTCP2 — 3..5); запись — `RouterInfo.cpp:1517` (только при
`address.v >= 3`), `v=2` пишется всегда (`RouterInfo.cpp:1524-1530`).

**Криптотип = версия + 2** (`SSU2Session.cpp:756`): 5 = ML-KEM-512,
6 = ML-KEM-768 (7 = ML-KEM-1024 только у destination'ов,
`Identity.h:76-80`). Длины ключа/шифртекста — `PostQuantum.h:35-46`:
512 — 800/768, 768 — 1184/1088, 1024 — 1568/1568.

**SSU2 v3/4** (`SSU2Session.cpp`):
- SessionRequest: после эфемерного `X` идёт AEAD-кадр с публичным
  ключом ML-KEM (`:752-758`, шифрование `:802-812`), noise
  инициализируется `InitNoiseXKStateMLKEM1` (`:789`);
- SessionCreated: AEAD-кадр с KEM-шифртекстом (`:991-1005`), после
  расшифровки — `Decaps` + `MixKey` (`:1088-1103`);
- те же кадры нужны в `SessionConfirmed` и token-ответах
  (`:851,898,915,1478,1527`, `SSU2OutOfSession.cpp:267`).

**NTCP2 v3/4/5** (`NTCP2.cpp`): версия -> ML-KEM 512/768/1024
(`:55-63`), `InitNoiseXKStateMLKEM` (`:81`), кадр pubkey в
SessionRequest и ciphertext в SessionCreated, увеличенные лимиты
рукопожатия (`NTCP2.h:35-36`, `NTCP2.cpp:197,274`). Без `OPENSSL_PQ`
i2pd отвечает `Unsupported` — это то, что мы сейчас и делаем
(`src/ntcp2_pool.rs`).

**Destination'ы.** Crypto key type 5/6/7 в LeaseSet2
(`Identity.h:76-80`), i2pd предпочитает ML-KEM-768
(`Destination.cpp:1095-1099`). Ратчет: `InitNoiseIKStateMLKEM` +
кадр encaps-ключа в New Session, кадр ciphertext в New Session Reply
(`ECIESX25519AEADRatchetSession.cpp:588-620,836-855,1112-1130`). При
LS2 с crypto type >= 5 наш `src/ecies_ratchet.rs` не откроет сессию
вовсе.

Своя noise-инициализация: `PostQuantum.cpp:335-410` (константы
`h`/`ck` — SHA256 от строки протокола `..._25519+MLKEM512/768_...`,
плюс MixHash публичного ключа). Порядок MixHash/MixKey — строго как
там.

## Порядок работ

1. `src/mlkem.rs`: обёртка над RustCrypto `ml-kem` (FIPS 203),
   512/768/1024; `generate/encaps/decaps` + длины как в
   `PostQuantum.h`. OpenSSL не тянем — у нас чистый Rust.
2. `src/crypto.rs`: `init_noise_xk_state_mlkem` /
   `..._mlkem1` (константы и порядок — по `PostQuantum.cpp`),
   `init_noise_ik_state_mlkem` для ратчета.
3. `src/ssu2_*.rs`: версия из `pq`-опции адреса собеседника, свой
   `pq` в RI (`src/router_info_address.rs`/`src/netdb.rs`), кадры
   KEM в Request/Created/Confirmed.
4. `src/ntcp2.rs`: v3/4/5 + лимиты handshake-сообщений.
5. `RouterConfig`: `ssu2_version`/`ntcp2_version` (по умолчанию 2),
   `pq=N` публикуем только если PQ реально умеем.
6. `src/ecies_ratchet.rs`: KEM-кадры для crypto type 5/6/7, чтобы
   ходить к destination'ам на ML-KEM.
7. Тесты: векторы из i2pd, затем живое рукопожатие с
   `~/.local/opt/i2pd-reseed` при `ssu2.version = 3/4` и
   `ntcp2.version = 3/4/5`.

39. **Числовые усечения: `NumericRange` + PeerTest на reserved-адрес.**

i2pd молча сужает числа в нескольких протокольных местах (см.
`notes/i2pd-bugs.md`, п. 30): `htobe32buf(uint64_t expiration/1000)`
(`I2NPProtocol.h:242-247`), `htobe32buf(GetExpiration()/1000)` и
`uint16_t cloveSize = payloadLength + 10` в `CreateGarlicClove`
(`ECIESX25519AEADRatchetSession.cpp:1319-1341`), `(int)expirationTime -
publishedTimestamp` → `htobe16buf` в `LocalLeaseSet2`
(`LeaseSet.cpp:928-962`), `uint8_t` счётчики записей в tunnel build.
Вместо `unwrap_or(MAX)`/`as` теперь `I2PError::NumericRange` и
`src/numeric.rs::narrow`; ошибка поднимается до вызывающего.

Затронуто: `i2np_message::to_ntcp2_bytes`, `garlic_block`
(`wrap_local`/`wrap_destination`/`to_i2np_message`), `lease`
(`to_buffer_ls2`), `local_destination` (published/expires),
`router`/`router_context` (garlic/tunnel test), `ssu2_block`
(`write_body`/`to_body`/`append_address` → `Result`), `ssu2_ack`,
`ssu2_fragments::handle_first_fragment`, `ssu2_engine::apply_event`,
`ssu2_send`, `stream` (mtu/resend delay), `tunnel_gateway`,
`short_tunnel_build`, `variable_tunnel_build`.

Фаззер `LeaseSet2` получил behavior assert: `NumericRange` при
пере-сериализации успешно разобранного LS2 — находка (на реальном
диапазоне секунды `u32` влезают обратно), а не «ожидаемый отказ».

Заодно `5d082222`: SSU2 PeerTest msg 2 не отправляет msg 5, если
endpoint Алисы в reserved-диапазоне (`SSU2Session.cpp:2704`,
`IsInReservedRange`). Гейт — `reservedrange` (`check_reserved`),
иначе netns-стенд на `10.66.0.0/24` перестаёт видеть результат теста.
`reserved` в `Ssu2Local` — enum, чтобы не глушить
`clippy::struct_excessive_bools`.

Тесты: `tests/numeric.rs`, `tests/net_util.rs`,
`tests/lease.rs::ls2_end_date_overflow_is_numeric_range`,
`tests/i2np_message.rs::ntcp2_bytes_expiration_overflow_is_numeric_range`,
`tests/garlic_block.rs::{wrap_local_expiration_overflow_is_numeric_range,
to_i2np_message_payload_overflow_is_numeric_range}`;
`tests/ssu2_pool.rs::peer_test_between_three_pools` теперь поднимает
узлы с `with_check_reserved(false)` (loopback — reserved).

40. **`reseed.proxy`: валидация хоста (CTL/`\0`/пустой).**

`URL::parse` в i2pd хост не проверяет (`notes/i2pd-bugs.md`, п. 31):
`\0` обрывает C-строку `getaddrinfo` (резолвится префикс), `\r\n`
рвёт строку `CONNECT` (инъекция заголовков в `Reseed.cpp:677`),
пустой хост даёт нерабочий запрос. В `src/reseed_proxy.rs` добавлен
`validate_host`: отказ на пустой хост и байты `<= ' '`/`0x7f`.
`parse_proxy` → `ProxyError::BadHost`, `http_connect_request` теперь
`Result` (внутри `http_connect` — `HandshakeError::Malformed`).
Лояльность к `[`/`]`/`@`/висящему `:` оставлена — `http://[.1:]`
даёт host `.1:`, как в i2pd.

Фаззер `ReseedProxy` переписан под этот баг: вместо ложных
утверждений «в хосте нет скобок/порта» он проверяет, что хост —
подстрока входа, CTL-свободен, а собранный `CONNECT` совпадает с
i2pd-форматом байт в байт (одна пустая строка в конце, без
инъекции), плюс отказ на CTL/пустом хосте цели. Старые артефакты
(1474 файла от прежней версии цели) перепроверены новым бинарником:
все проходят, каталог очищен; прогон — 766 997 исполнений,
артефактов нет.

41. **SSU2: восстановление `max payload` после `Path Response` (`4bf3dbf1`).**

`SendPathChallenge` урезает `m_MaxPayloadSize` до минимального MTU
(`AdjustMaxPayloadSize (SSU2_MIN_PACKET_SIZE)`, 1280) и окно до
`SSU2_MIN_WINDOW_SIZE`; до `4bf3dbf1` это оставалось навсегда. Теперь
подтверждённый `Path Response` зовёт `AdjustMaxPayloadSize ()` и
возвращает размер пакета (окно — нет, его растит congestion control).

У нас: `DataSessionParams::ipv6`, `Ssu2DataSession::max_payload_before_challenge`
(запоминаем при первом челлендже, пока путь не подтверждён),
`SendState::reset_window_to_min`, восстановление в
`apply_event`/`PathResponse` при совпавшем challenge. Тесты —
`tests/ssu2_engine.rs::{path_challenge_and_response_roundtrip,
path_response_with_wrong_challenge_keeps_reduced_max_payload}`.
Заодно уточнено в `src/ssu2_policy.rs`, что `SSU2_MIN_PACKET_SIZE`
42. **Garlic: запрет вложенного garlic-clove'а (`5ab332dd`).**

i2pd: `HandleCloveI2NPMessage` сразу отбрасывает clove с типом
`eI2NPGarlic` (`RouterContext.cpp:1274`), иначе получается рекурсивная
обработка garlic-сообщения. У нас `process_local_clove` раньше звал
`handle_garlic` рекурсивно и пытался вернуть ответ наружу (чего
`RouterContext` сделать не может) — теперь `warn!` и `Ok(())`, как
`return false` в i2pd. Тест —
`tests/router_context.rs::handle_garlic_rejects_nested_garlic_clove`
(под старым кодом мусорный вложенный garlic дал бы `Err`).

43. **Разбор остальных коммитов i2pd `c536494c..b0e0f321`.**

- `9f30548f` (SSU2: повтор `TokenRequest` по таймеру; `headerXLen`
  вместо жёстких 48) — у нас уже правильно: `ssu2_conn` хранит
  `sent_handshake` как готовые пакеты целиком (`remember_handshake`),
  `TokenRequest` туда попадает, а `headerX`-буфера нет, поэтому
  лишних 32 байт при повторе не уходит. Действий не нужно.
- `147c6938` (SOCKS-сервер: `AUTHNUM == 0` → `AUTH_UNACCEPTABLE`) —
  SOCKS-сервера у нас нет (есть только клиент в `reseed_proxy.rs`),
  не применимо. Учесть при реализации `tcp_bind_os`/SOCKS-прокси.
- `7c1b52b4` (b32/b33: обрезанный адрес оставлял хвост ключа
  неинициализированным) — не применимо: `Tag::from_base32`/
  `I2PHash::from_base32` идут через `base32::decode_to::<N>` и требуют
  точную длину; b33/AddressBook/Blinding не реализованы.
- `77d589b6` (`ssu2.mtu4`/`ssu2.mtu6`: не сужать `int` из `GetMTU` до
  `uint16_t`) — не применимо: опций MTU и `GetMTU` нет, `max_payload`
  считается от `SSU2_MAX_PACKET_SIZE`. Учесть, когда появится
  `ssu2.mtu4/6` и определение MTU интерфейса (это же нужно для
  `AdjustMaxPayloadSize` от локального адреса, сейчас 1500 всегда).
- `e83c2b92`, `5ab332dd`, `4bf3dbf1` — реализованы (итерации 42–44).
  `2c218561` (Profiling stan: длительность сессий по транспортам),
  `dfe1ddd7` — по-прежнему отложены: стора профилей ещё нет
  (`limits.zombies` уже считается — итерация 45).

44. **Фаззер state machine SSU2 data-сессии (`Ssu2Session`).**

По требованию AGENTS («для state machine фаззинг-цель обязательна»):
детерминированная пара сессий (Alice/Bob, фиксированные ключи), события
подаются из входа — постановка I2NP, `flush`/`resend`, сырой `recv`,
`Path Challenge`/`Path Response`, `KeepAlive`, `Termination`,
`establish`/`terminate`. Без сокетов, часов и `rand`: время двигает
вход, «рандом» — `Rolls`.

Проверяются инварианты, а не только отсутствие паник: собранный пакет
обязан разобраться второй сессией; повторная доставка того же пакета не
даёт `I2NP` (дедуп); окно в `[16, 256]`; `max_payload` — только 1440
или урезанный 1220; payload доставленного I2NP совпадает с
поставленным; `NumericRange` — находка. Прогон: 455 865 исполнений
(два прогона 90+60 с), 5045 новых путей, артефактов нет.

## Грепы следующей итерации

```sh
grep -rn "pq\|CRYPTO_KEY_TYPE" src/router_info_address.rs src/netdb.rs src/identity.rs | head -40
grep -rn "version" src/ssu2_handshake.rs src/ssu2_crypto.rs src/ntcp2.rs | head -40
grep -n "InitNoiseXKStateMLKEM" -A50 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/PostQuantum.cpp
grep -n "MLKEM" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp | head -30
grep -n "MLKEM" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NTCP2.cpp | head -30
grep -n "MLKEM" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/ECIESX25519AEADRatchetSession.cpp | head -30
grep -rn "version = 4\|ssu2.version\|ntcp2.version" ~/.local/opt/i2pd-reseed/i2pd.conf
```

# Итерация 2026-12-09 (29): поиск `LeaseSet2` (клиентская ветка)

## План (держать в файле — контекст сессии стирается)

Цель: наш роутер умеет найти `LeaseSet2` чужого destination'а по его
хешу, сохранить и затем отправить ему `Data`. Без этого reg.i2p
недостижим: `build_destination_garlic` возвращает `Ok(None)`, пока LS
нет в LSDB.

**Правило итерации: поведение не менять, делать как в i2pd.** Первая
попытка шла коротким путём (LS-запрос через `NetDbRequests`, `Normal` в
проводе, прямой ответ, хранение LS не-флудфиллом, bootstrap-фолбэк на
не-флудфиллы) — это расхождения, они откачены 2026-12-09. Ниже —
зафиксированные расхождения и честный план.

Опорные точки i2pd:

- `NetDbRequests::RequestedDestination` — **только** `RouterInfo` и
  exploratory: `CreateRequestMessage` вызывает
  `CreateRouterInfoDatabaseLookupMsg` /
  `CreateExploratoryDatabaseLookupMsg` (`NetDbRequests.cpp:36-74`).
  `LeaseSet`-запросов в `NetDbRequests` нет.
- Клиентский поиск LS — `LeaseSetDestination::RequestDestination`
  (`Destination.cpp:786-860`): `DatabaseLookup` с флагами
  `DELIVERY | LEASESET | ECIES` и ответом через **свой входящий
  туннель** (`CreateLeaseSetDatabaseLookupMsg`,
  `I2NPProtocol.cpp:181-215`); состояние — `m_LeaseSetRequests`.
- Ответ приходит destination-доставкой (туннель/garlic) в
  `LeaseSetDestination::HandleDatabaseStoreMessage`
  (`Destination.cpp:400-540`): проверка подписи и типа, обновление,
  запись в `m_RemoteLeaseSets`.
- `NetDb::HandleDatabaseStoreMsg` (`NetDb.cpp:869-875`): не-флудфилл
  `LeaseSet` **игнорирует** (`LeaseSetIgnored`).
- `NetDbRequests::HandleDatabaseSearchReplyMsg` → `RequestRouter`
  (`NetDbRequests.cpp:381-460`): на каждый хеш из ответа — поиск его
  `RouterInfo`, если его нет или он старше часа. Это поведение
  реализовано и оставлено.

## Расхождения, которые нельзя допускать (откачены)

29.1 **Bootstrap-фолбэк на не-флудфиллы.** В `tick_netdb_requests`
была ветка «флудфиллов ещё не знаем — спрашиваем любого известного
роутера (`closest_routers`)». i2pd так не делает: он стартует с
reseed'а, где флудфиллы уже есть, и `SendNextRequest` берёт только
`GetClosestFloodfill`. Ветка удалена; если флудфиллов нет — это
задача reseed/bootstrap (импорт RI, reseed-клиент), а **не** смена
семантики поиска. Греп: `closest_routers` в `tick_netdb_requests`
быть не должно.

29.2 **LS-запрос как `Normal` через `NetDbRequests`.** В провод уходил
`Normal`, чтобы не-флудфилл ответил `DatabaseSearchReply`, а ответ
просили напрямую (`reply_tunnel_id = None`). Это не i2pd: явный LS
ищется `LeaseSet`-запросом с `DELIVERY|ECIES` через свой туннель, а
состояние живёт в destination-слое. `new_normal`, LS в
`NetDbRequests` и тесты откачены.

29.3 **Хранение LS не-флудфиллом в netDb/LSDB.** `store_lease_set`
принимал LS у любого роутера и убирал `LeaseSetIgnored`. i2pd
netDb-путь у не-флудфилла LS дропает; клиентский кэш — отдельный
`m_RemoteLeaseSets` в destination-слое (`Destination.cpp:400-540`).
Восстановлено: флудфилл-only + `LeaseSetIgnored`; прямой ответ
netDb-пути LS не сохраняет.

## Честный план

1. Reseed/bootstrap: получить RI флудфиллов (свой reseed-клиент или
   импорт из локального i2pd) — без этого LS-поиск не стартует.
2. Destination-слой: `m_LeaseSetRequests`-аналог в `RouterContext`
   (ключ — `IdentHash` destination'а), `request_lease_set`,
   `DatabaseLookup::new_lease_set` с `reply_tunnel_id` своего
   входящего туннеля и `ECIES`-флагом.
3. Приём ответа через туннель/garlic: `handle_destination_database_store`
   (аналог `LeaseSetDestination::HandleDatabaseStoreMessage`) —
   проверка LS2, запись в клиентский кэш, завершение запроса.
   `build_destination_garlic` читает кэш.
4. `DatabaseSearchReply` уже заводит поиски RI (оставлено).
5. Живой прогон: наш роутер цепляется к `~/.local/opt/i2pd-reseed`
   (SSU2 `127.0.0.1:23457`/NTCP2 `:23456`, `reservedrange=false`),
   просит LS2 reg.i2p
   (`shx5vqsw7usdaunyzr2qmes2fq37oumybpudrd4jjj4e4vk4uusa`).
6. `rustfmt --edition 2024`, `cargo test --all-targets`,
   `cargo clippy --all-targets`, коммит.

## Сделано (пункты 2–4, 6)

- `src/lease_set_requests.rs` — state machine запросов:
  - `LEASESET_REQUEST_TIMEOUT_MS = 1200`, `MAX_LEASESET_REQUEST_TIMEOUT_MS
    = 17000`, `MAX_NUM_FLOODFILLS_PER_REQUEST = 7`
    (`Destination.h:52-56`);
  - `request()`: живой дубликат — `Duplicate`, старше 17 с —
    `ExpiredDuplicate` (`Destination.cpp:898-910`);
  - `next_step()` — путь таймера: общий предел и интервал, лимита
    флудфиллов **нет** (`Destination.cpp:975-1005`);
  - `note_search_reply()` — путь `DatabaseSearchReply`: лимит 7 есть,
    отправка немедленная, общий предел не проверяется
    (`Destination.cpp:607-634`); признак `resend_now` в запросе;
  - `mark_sent()` кладёт флудфилл в `excluded`, считает `attempts`.
- `RouterContext`:
  - `remote_lease_sets: Lsdb` — клиентский кэш (i2pd
    `m_RemoteLeaseSets`), отдельный от флудфилл-`lsdb`;
  - `handle_destination_database_store` — проверка LS2 и подписи,
    `ident == key`, свой LS не храним, истёкший/unpublished
    отвергается, ожидающий запрос завершается при любом исходе
    (`Destination.cpp:401-568`);
  - `request_lease_set` — `IsReady` (`Destination.h:157`) + наличие
    флудфилла; `tick_lease_set_requests`/`send_lease_set_lookup` —
    `DatabaseLookup::new_lease_set` с ECIES-ответом и регистрацией
    reply key/tag в `tag_keys`, отправка через свой исходящий туннель
    (`Destination.cpp:919-971`); при провале первой отправки — вторая
    попытка следующему флудфиллу (`Destination.cpp:884-897`);
  - `handle_destination_search_reply` — RI-поиски по новым пирам и
    немедленный `resend_now` (`Destination.cpp:578-611`);
  - `build_destination_garlic` читает `remote_lease_sets` и при
    промахе запускает поиск (i2pd `FindLeaseSet` +
    `RequestDestination`, `Destination.cpp:209-240`);
  - `expire_lease_sets` чистит и клиентский кэш
    (`CleanupRemoteLeaseSets`, `Destination.cpp:1026-1041`).
- `Router::tick` → `send_lease_set_lookups`: отправка туннельных
  сообщений через транспорт.
- `tests/lease_set_requests.rs` — 9 тестов state machine;
  `tests/router_context.rs` — полный путь «запрос → `DatabaseLookup` →
  тег-garlic с `DatabaseStore` → кэш»; `tests/stream.rs` — LS2 в
  клиентском кэше.
- Фаззинг-цель `fuzz/fuzz_targets/LeaseSetRequests.rs` (behavior
  assert'ы: переходы вне таблицы, дубликаты, лимиты, немедленный
  resend после общего предела, идемпотентность `complete`).

**`LeaseSet` типа 1 не поддерживаем осознанно**: формат устарел,
разработчик i2pd собирается его вырезать; клиентский путь — только
`LeaseSet2` (тип 3). Клиентский кэш тип 1 отбрасывает.

### Пункт 5: живой прогон в netns-лаборатории

Интернет-стенд не нужен: сеть из трёх i2pd (`run_netns_lab.sh`), на
узле 3 — серверный туннель i2pd, который публикует `LeaseSet2` своего
destination'а. Наш роутер (`--uu --uu-lease-set 3`) включает свой
destination и пул туннелей, публикует свой `LeaseSet2` (подтверждение
пришло), затем ищет чужой:

```
LeaseSet2 получен: 619 байт, истекает через 565 с; в клиентском кэше 1
```

То есть полный путь «`DatabaseLookup` с ECIES-ответом через свой
исходящий туннель → флудфилл i2pd → `TunnelGateway` в наш входящий →
тег-garlic → `DatabaseStore` → `remote_lease_sets`» проверен на живой
сети, а не на подделках.

29.4 **Выбор флудфилла для LS-запроса.** Живой прогон вскрыл
расхождение: `send_lease_set_lookup` (и проверка в
`request_lease_set`) искали флудфилла по сырому адресу destination'а,
а i2pd `NetDb::GetClosestFloodfill` внутри переводит его в суточный
routing key (`CreateRoutingKey`, `NetDb.cpp:1338`). Публикация своего
LS routing key уже считала. Исправлено — иначе запрос уходит не к
тому флудфиллу, у которого лежит LS. Греп:
`closest_floodfills_excluding(dest` быть не должно.

30. **Async-API приложения: `Router::serve`, `tcp_stream`, `tcp_bind_*`.**

30.1 `src/app.rs` — сокет-подобный слой над `StreamManager`
(`StreamingDestination`, `Destination.cpp:1279-1313`; диспетчеризация
`Streaming.cpp:2226-2390`). Фасад `RouterApp`: `b32`, `tcp_stream`,
`tcp_stream_to`, `tcp_bind_inapp`, `tcp_bind_os`/`tcp_bind_os_on`.
Половины `Session`/`Reader`/`Writer` и `Client` для callback'а.
`Router::serve` включает destination, streaming и пул туннелей и уводит
роутер в задачу-актор (`run_with_app` в `src/router.rs`); состояние не
делится — команды идут через `mpsc`, ответы через `oneshot`.

30.2 Чистое ядро `AppState` поверх шва `StreamBackend` (для
`RouterContext` — делегирование в `stream_*`, клиентский LS-кэш и пул
туннелей). Отложенный `Connect` до `LeaseSet2` (таймаут
`APP_CONNECT_TIMEOUT_MS` — как `MAX_LEASESET_REQUEST_TIMEOUT`),
отложенный `Read`, предел `APP_MAX_PENDING_READS`.

30.3 Backpressure — как в i2pd: `Stream::Send` кладёт в `m_SendBuffer`
без лимита, окно ограничивает только пакеты «в полёте»
(`Streaming.cpp:1030-1060`), поэтому `Writer::write` возвращает длину
сразу после постановки в очередь. Нулевое чтение: `if (!len) return 0;`
(`Streaming.cpp:967`) — `Reader::read(&mut [])` даёт 0 без обращения к
актору, внутренний `Command::Read { max: 0 }` отвергается, чтобы «0
байт» не путался с EOF.

30.4 Тесты: `tests/app.rs` (ядро на подделке `StreamBackend` + половины
через мини-актор), `tests/stream.rs::app_state_connects_and_roundtrips_over_garlic`
(два настоящих `RouterContext`, ECIES-garlic). Фаззинг:
`fuzz/fuzz_targets/StreamApp.rs` (произвольная последовательность
команд/событий backend'а, behavior assert'ы на состояния и пределы).

30.5 Апстрим после `6ae68325`: `b14a4eb9` (PR #2693) исправил
перевёрнутый троттлинг `SSU2Session::Resend` — наш дефолт
`Ssu2Policy::can_attempt_resend` теперь `now >= last + MIN`
(`notes/i2pd-bugs.md`, п. 3). `92ae568b` (pending outgoing session on
terminate) у нас уже покрыт: `remove_session_reason` чистит
`by_endpoint`/`by_ident`.

Осталось: главный бинарник с конфигом (`src/bin/common/main.rs`),
UDP-форма API (`WANTS.txt`), постоянные ключи destination'а.

## Грепы следующей итерации

```sh
grep -n "pub fn serve\|run_with_app\|pump_app" src/app.rs src/router.rs
grep -n "tcp_stream\|tcp_bind_inapp\|tcp_bind_os" -A20 src/app.rs
grep -n "fn start_connect\|fn poll_connects\|fn try_read\|fn dispatch" -A25 src/app.rs
grep -n "impl StreamBackend for RouterContext" -A60 src/app.rs
grep -n "StreamingDestination::" -A20 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp
grep -n "m_LocalPort\|Accept" /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp | head -20
grep -rn "RouterConfigBuilder\|ListenEndpoint\|RouterConfig::builder" src examples src/bin
grep -n "struct Ssu2Pool\|fn start_connect\|by_endpoint" src/ssu2_pool.rs
```

31. **Основной бинарник: i2pd-совместимый конфиг, ключи, сборка роутера.**

31.1 `src/bin/common/conf.rs` — `i2pd.conf` тем же INI-форматом, что
`boost::program_options::parse_config_file` (`Config.cpp:497`):
`[section]`, `key = value`, `#`-комментарии. Разбор — `serde` поверх
`config` (`rust-ini`), поэтому имена полей `Settings` совпадают с
опциями i2pd. Дефолты — из `Config.cpp:26-120` (`netid=2`,
`host=""`, `nat=true`, `port=0`, `ipv4=true`, `ipv6=false`,
`reservedrange=true`, `log/loglevel`), версия транспорта — 2
(в PQ-сборке i2pd 4, у нас `Unsupported`). Публикация адреса повторяет
`RouterContext::NewRouterInfo` (`RouterContext.cpp:100-200`):
`nat=false` → `address4`, иначе `host`; порт — свой
`[ssu2]/[ntcp2] port`, иначе общий `port`.

Осознанные отличия (описаны в модуль-доках): неизвестные ключи
игнорируются (boost бросает `unknown_option` — настоящий `i2pd.conf`
иначе нечитаем), повтор ключа — последнее значение (boost —
`multiple_occurrences`), `--set key=value` перекрывает файл,
`log=syslog` и версии 3/4/5 — `Unsupported`.

31.2 `src/bin/common/keys.rs` — раскладка `datadir` как
`RouterContext::Load`/`NewNTCP2Keys`/`NewSSU2Keys`
(`RouterContext.h:31-90`): `router.keys` = identity (391) + crypto
private (32) + signing private (32) = 455, `ntcp2.keys` = 32+32+16 = 80,
`ssu2.keys` = 32+32+32 = 96. Секреты пишутся с правами `0600`.
Битые `ntcp2.keys`/`ssu2.keys` пересоздаются (как i2pd), битый
`router.keys` — ошибка запуска: личность не затирается.

31.3 `src/bin/common/main.rs` — `clap` (`--conf`, `--datadir`,
`--set key=value`), `tracing` по `log`/`logfile`/`loglevel`
(`RUST_LOG` приоритетнее), ключи из `datadir`, сокеты по
`bind_addr`, один `BanList` на SSU2+NTCP2 (`Transports::m_BanList`),
`Ssu2Local::with_private_keys` + `Ntcp2Local::from_config`,
`Router::serve(&AppConfig::new(...))`, остановка по Ctrl-C.
`src/bin/common/i2pd.conf` — образец файла.

Ограничения: SSU2 и NTCP2 делят один static-ключ (`RouterConfig`
хранит один `ntcp2_static`), ключи destination'а эфемерные,
`router.info`/netDb между запусками не сохраняются.

31.4 Тесты и фаззинг: `tests/conf.rs` (14 тестов: дефолты, разбор,
CLI-перекрытия, ошибки, адресация, `~`), `tests/keys.rs` (10 тестов:
roundtrip, длины, права 0600, пересоздание битых ключей, сохранение
личности). Фаззинг-цели `fuzz/fuzz_targets/Conf.rs` (инварианты
конфигурации: версия 2, `ipv4 || ipv6`, порт транспорта, семейство
рекламируемого адреса, детерминизм) и `Keys.rs` (длины, roundtrip
`parse`↔`to_bytes`, стабильность `router.keys` при пере-сериализации).
Прогон: `Conf` — 312 554 исполнения, `Keys` — 3 323 631, артефактов
нет; `new_units_added` 6275/980.

32. **Раздельные static-ключи SSU2 и NTCP2.**

В i2pd это разные пары (`m_NTCP2Keys`/`m_SSU2Keys`, `RouterContext.h`),
а `RouterConfig` держал одну (`ntcp2_static`) и подставлял её в SSU2-адрес
(`s=`). Добавлено поле `ssu2_static` + builder `ssu2_keys(static, intro)`;
`ssu2_intro_key` остался как «intro без отдельного static» и подставляет
пару NTCP2 (прежнее поведение, тесты/примеры не меняются).
`RouterConfig::ssu2_static()` — новый аксессор; `build_router_info`
берёт `s=` каждого транспорта из своей пары, `Ssu2Local::from_router_config`
— приватный ключ SSU2. Бинарник читает `ssu2.keys` и передаёт его через
`ssu2_keys`; предупреждение о расхождении с `ntcp2.keys` убрано.

Тесты: `tests/config.rs::build_router_info_ssu2_has_separate_static_key`,
`ssu2_static_defaults_to_ntcp2_pair`; `tests/ssu2_pool.rs` зелёный.

Осталось: постоянные ключи destination'а (`*.dat` в `datadir`),
сохранение `router.info`, `log=syslog`, выбор случайного порта как
`SelectRandomPort` (сейчас ОС), `ntcp2.keys` не создаётся, если NTCP2
выключен (сейчас создаётся всегда).

33. **Хранилище netDb на диске (`netDb/r*/routerInfo-*.dat`).**

Раскладка i2pd (`fs::HashedStorage`, `FS.cpp:275-360`): 64 подкаталога
`r<символ base64>`, файл `routerInfo-<ident base64>.dat`; base64 —
i2p-алфавит с padding (`Base.cpp:77-138`). `src/netdb_store.rs`:
`path_for`/`subdir_for`/`file_name_for` — чистые, их гоняет фаззер;
`reject_reason` повторяет `NetDb::LoadRouterInfo` (`NetDb.cpp:532-557`):
недостижимый (нет адресов/чужой `netId`/нет `router.version`), старше
180 суток (`NETDB_MAX_OFFLINE_EXPIRATION_TIMEOUT`) или версия < 0.9.57
без `OPX` — файл удаляется. `Store::load_into` не кладёт свой RI в
netDb; `Store::sync` пишет изменившиеся RI и удаляет пропавшие, но не
трогает `own` — как `SaveUpdated`, где свой RI пропускается
(`r == own`, `NetDb.cpp:676`).

`Router::with_netdb_store(store, interval)` + запись по тику раз в
`persist.netdbinterval` (clamp 15..1800 с, дефолт 60 — `Config.cpp:387`,
`NetDb::Start`) и финальная синхронизация при остановке.
Бинарник загружает netDb до запуска транспортов (`NetDb::Load` ->
`NetDb::Start`, `NetDb.cpp:57-62`) и пишет `datadir/router.info`
(`RouterContext::UpdateRouterInfo`, `RouterContext.cpp:262-295`).
Переиспользование `router.info` при старте (caps/family, как
`RouterContext.cpp:1196-1215`) — не сделано.

Тесты: `tests/netdb_store.rs` (14: раскладка, фильтры, удаление
битых/старых, `load_into`, `sync`), `tests/conf.rs` — clamp
`persist.netdbinterval` (15..1800 с, дефолт 60). Фаззер
`fuzz/fuzz_targets/NetDbStore.rs`: путь не выходит за корень, фильтр
детерминирован и монотонен по времени, `TooOld` невозможен при
`now_ms = 0`, `OldVersion` — ровно «старая версия без high-bandwidth»,
чужой `netId` всегда `Unreachable`. Прогон: `NetDbStore` — 1 828 235
исполнений (5041 новых пути), `Conf` после добавления `[persist]` —
203 005; артефактов нет. Smoke: `--datadir` с одним чужим RI —
`loaded = 1`, `router.info` записан.

Не сделано: reseed (`reseed.file`/`reseed.zipfile`/`reseed.urls`,
SU3-подпись), поэтому пустой netDb сам не пополняется; истечение RI в
netDb (`SaveUpdated` expiration) не реализовано — файлы вычищаются
только при следующей загрузке по возрасту (180 суток).

34. **Exploratory-пул по умолчанию — первые исходящие соединения.**

В текущем i2pd (3.0.0-272) `Transports::ConnectToRandomRouters` уже
нет: соединения появляются при сборке собственных туннелей. Путь i2pd:
`Tunnels::ManageTunnels` (`Tunnel.cpp:990-1020`) создаёт exploratory-пул
с размерами `exploratory.*` (`Config.cpp:333-337`: 2/2 хопа, 3/3
туннеля), а `TunnelPool::CreateTunnels` → `SelectNextHop` →
`NetDb::GetRandomRouter` выбирает хопы из netDb.

`common` читает `[exploratory.inbound]`/`[exploratory.outbound]`
(`length`, `quantity`, дефолты 2/2/3/3), создаёт пул (`exploratory`
признак добавлен в `TunnelPoolConfig`) и включает его до `Router::new`.
`RouterContext::manage_tunnels` передаёт признак в
`NetDbPeerSelector::with_exploratory`, поэтому exploratory-пул берёт
хоп со средней загрузкой (`D`), а клиентский — нет (`NetDb.cpp:1195`).
Нулевые туннели (`hops == 0`) по-прежнему `TODO(tunnels)`.

Тесты: `tests/conf.rs` (разбор `[exploratory.*]`, отрицательные
значения → 0, дефолты), `tests/router_context.rs`
(`exploratory_pool_allows_medium_congestion`). Фаззер
`fuzz/fuzz_targets/TunnelPool.rs`: произвольная последовательность
`manage`/`expire`/`TestTunnels`/`ProcessTunnelTest`/`HandleTunnelData`/
`handle_reply` с поддельным селектором; инварианты — лимит build'ов на
тик, пул без туннелей/хопов не строит, `next_*` отдаёт только
established, повторный `expire` идемпотентен, чужой `tunnel_id` не
даёт блоков, в далёком будущем всё истекает. Прогон: `TunnelPool` —
67 262 исполнения (1336 новых путей), `Conf` с `[exploratory.*]` —
145 366; артефактов нет. Smoke на отдельном
i2pd 3.0.0-272 (`bandwidth = X`, SSU2 127.0.0.1:12355): наш роутер
сам подключился по SSU2, построил входящий и исходящий туннели и
участвовал в чужих — WARN/ERROR нет.

Не сделано: reseed (SU3), `router.info` при старте не переиспользуется,
нулевые туннели.

35. **Reseed: SU3/ZIP, подпись и HTTPS-опрос серверов.**

`reseed` повторяет `Reseeder` (`libi2pd/Reseed.cpp`) и разбит на чистые
парсеры и оркестрацию:

- `src/su3.rs` — заголовок, лимит 128 МБ, типы (zip/3), подпись
  `RSA-SHA512-4096` как сырое `s^e mod n` с `e = 65537` и сравнением по
  правому краю (`Reseed.cpp:213-336`);
- `src/reseed_zip.rs` — локальные заголовки, stored/deflate, CRC только
  для deflate, data descriptor, `compressedSize + 4`, побайтовый поиск
  `PK\x07\x08`, размер файла 64 МБ, имя < 255 (`Reseed.cpp:350-533`);
- `src/reseed_http.rs` — инкрементальный разбор ответа (Content-Length,
  chunked, EOF) с лимитом 129 МБ; используется `https.rs`;
- `src/reseed.rs` — `Bootstrap` (`reseed.file` → URL/файл → SU3, иначе
  `reseed.zipfile`, иначе 10 попыток по 30 с с бюджетом 180 с), загрузка
  PEM-сертификатов (`x509-parser`: CN издателя + RSA-модуль 512 байт),
  вставка RI и очистка netDb, если больше половины старше 270 ч
  («Mammoth's shit», `Reseed.cpp:494-512`);
- `src/reseed/client.rs` — TLS без проверки сертификата (`verify_none`,
  `Reseed.cpp:630`), полный URL в request-target, `User-Agent:
  Wget/1.11.4`, редиректы 301/302/307 при `reseed.followredirect`.

`RouterContext::add_reseeded_router_info` применяет те же правила
времени, что `handle_database_store` (не из будущего, не старше
`NETDB_MAX_EXPIRATION_TIMEOUT`). `common` после `load_netdb` вызывает
reseed при `RI < reseed.threshold` **или** `floodfills < 5` **или** нет
пригодного пира (`NetDb::Start`, `NetDb.cpp:69-75`). Конфиг читает
`[reseed]` (дефолтный список 19 URL — дословно `Config.cpp:266-302`) и
`[meshnets]`; `reseed.proxy` и `meshnets.yggdrasil = true` отвергаются
как `Unsupported`, а не игнорируются.

Тесты: `tests/su3.rs` (8: заголовок, magic/типы/лимиты/обрезка,
подпись настоящим тестовым RSA-ключом), `tests/reseed_zip.rs` (8:
stored/deflate/CRC/data descriptor/лимиты/ранний останов),
`tests/reseed.rs` (10: пороги, подсчёт, очистка, сертификат, локальный
ZIP, пустой список URL), `tests/reseed_http.rs` (7: куски ответа,
Content-Length, chunked, EOF), `tests/conf.rs` (+3: дефолты `[reseed]`,
разбор секции, отказ `proxy`/Yggdrasil).

Фаззеры: `Su3` — 1 907 347 исполнений (2322 новых пути, 45 с),
`ReseedZip` — 652 083 (4851), `ReseedHttp` — эмуляция ответа сервера
кусками: 682 465 (3470, 90 с). Инварианты: лимиты заголовка/файлов,
stored без CRC, `report.added <= files`, очистка обнуляет `added`,
при `verify = true` и пустой таблице сертификатов не принимается ни
один RI. Артефактов нет.

Не сделано: `reseed.proxy`, Yggdrasil (`reseed.yggurls`/`meshnets`),
live-проверка скачивания с настоящего reseed-сервера, истечение RI в
netDb.

36. **Постоянная идентичность destination'а (`destination.keys`).**

Раньше ключи destination'а генерировались на процесс, и b32 менялся
после перезапуска (`// TODO(destination-keys)`). Теперь `common` держит
их в `datadir/destination.keys` рядом с `router.keys`: формат тот же
[`uu_i2p::I2PPrivateKeys`] (identity 391 + crypto private 32 + signing
private 32, 455 байт), отдельный парсер не нужен.

`keys::load_or_create_destination` повторяет поведение
`load_or_create_router`: файла нет — генерируем `EdDSA` + `ECIES-X25519`
и пишем с правами `0600`; файл битый — запуск падает с
`Error::Identity { file, error }`, личность не перезаписывается
(в i2pd клиентские destination'ы лежат в `destinations/<ident>.<keyType>.dat`,
`Destination.cpp:1542`; ключ не перегенерируется молча).

`Error::Keys` заменён на `Error::Identity { file, error }`, чтобы
ошибка называла конкретный файл (`router.keys`/`destination.keys`).

Тесты `tests/keys.rs` (+3): b32 переживает повторную загрузку, битый
`destination.keys` не перезаписывается, сообщение об ошибке содержит
имя файла; проверка прав `0600` расширена на новый файл. Фаззер `Keys`
покрывает общий формат `I2PPrivateKeys` (комментарий обновлён). Оба
файла — один и тот же wire-формат, поэтому отдельная цель не нужна.

Не сделано: `router.info` при старте не переиспользуется, истечение RI
в netDb.

37. **Истечение RI в netDb (`NetDb::SaveUpdated`).**

До этого netDb только пополнялся: старые/недостижимые RI оставались
в выборе навсегда. Теперь у [`FullRouterInfo`] есть динамический флаг
`unreachable` (`RouterInfo::m_IsUnreachable` в i2pd): он не входит в
wire-формат, при разборе `false`, новый RI снимает его при вставке.
[`NetDb::is_reachable`] учитывает флаг поверх статических правил
[`Reachability`], [`NetDb::set_unreachable`] его меняет.

`NetDb::expire_router_infos` повторяет `NetDb::SaveUpdated`
(`NetDb.cpp:639-741`), без I/O и без глобального времени: все факты
приходят в `ExpirationFacts` (сейчас, uptime, свой ident, флудфилл ли
мы, число соединений, `is_low_rate`, подключённые/доверенные пиры).

- `checkForExpiration` = `total > NETDB_MIN_ROUTERS (90)` и uptime
  больше `NETDB_CHECK_FOR_EXPIRATION_UPTIME` (10 мин);
- после часа uptime срок для не-флудфилла
  `90 мин + (27 ч - 90 мин) * 90 / total`, для флудфилла — 1 час
  (`NETDB_FLOODFILL_EXPIRATION_TIMEOUT`), иначе 27 часов;
- `isOffline` = проверка включена и соединений меньше
  `NETDB_MIN_TRANSPORTS (10)`; ниже 90 роутеров/5 флудфиллов,
  при `is_low_rate` и `isOffline` ранее помеченные «оживают»;
- недостижимы: нет `reachable_transports`, версия ниже 0.9.57 без
  high-bandwidth, timestamp из будущего больше 2 минут, возраст больше
  срока, «полу-истечение» при `total > 8000` (первый байт XOR
  routing key с нашим ident ≥ 2, если мы флудфилл);
- подключённый/доверенный пир снимает флаг (`NetDb.cpp:724`).

`total`/`total_floodfills` считаются как в i2pd, где свой RI лежит в
`m_RouterInfos` (+1 к длине хранилища). Как только `total - deleted`
опускается до 90, проверка возраста выключается — за проход истекает
не больше `total - 90` записей.

`Router::tick` перед `sync_netdb` вызывает `expire_netdb`: `now_ms` —
системные часы (как `GetMillisecondsSinceEpoch`), uptime — по часам
роутера (в тестах `FakeClock`). `Router::handle_event` на
`Established` снимает флаг немедленно. `NetDbStore::sync` не пишет
недостижимые RI и удаляет их файлы (`NetDb.cpp:727-731`), а после
«оживления» пишет заново.

Не реализовано и помечено `TODO`: профили пиров
(`TODO(profiles)`), точная доля успешных сборок туннелей
(`TODO(tunnels)`, поэтому `is_low_rate = false`), доверенные роутеры
(`TODO(transports)`).

Тесты: `tests/netdb.rs` (+6: до 10 минут проверки нет; сокращённый срок
и остановка на 90; часовой срок у флудфилла; «оживление» при малом
netDb; будущее/старая версия; новый RI снимает флаг),
`tests/netdb_store.rs` (+1: файл недостижимого RI удаляется и
возвращается после «оживления»), `tests/router.rs` (+1: `tick`
помечает истёкшие RI). Фаззер `fuzz/fuzz_targets/NetDb.rs` — state
machine: вставка/`add_router_info`/`expire`/`set_unreachable`/`retain`/
`clear`; инварианты — согласованность `unreachable` и `is_reachable`,
`expired + revived <= len`, `checked` по формуле, `retain` —
подмножество, `expire` не добавляет/не удаляет записи. Прогон:
`NetDb` — 55 421 исполнение (1397 новых путей, 60 с), артефактов нет;
первый прогон нашёл ошибку в самом фаззере (сравнивал `unreachable` с
`Some(false)` для статически недостижимого RI) — поправлен assert.

Не сделано: профили, `limits.zombies`, доверенные роутеры, Yggdrasil.

38. **`reseed.proxy`: HTTP CONNECT и SOCKS5.**

До этого `reseed.proxy` отвергался конфигом. Теперь это рабочий
параметр, повторяющий `Reseeder::HttpsRequest` (`Reseed.cpp:663-720`).

`src/reseed_proxy.rs`:

- `parse_proxy` повторяет `i2p::http::URL::parse`, а не `url::Url`:
  схема — всё до `://`, иначе `UnsupportedScheme` (i2pd пишет
  «Bad proxy url»); понимаются только `http` и `socks`, поэтому
  `socks5://` отвергается, как и в i2pd (`Reseed.cpp:637`);
- порт `0`/отсутствует → 80 для `http`, 1080 для `socks`; пустой
  порт (`http://host:`) — ошибка, как `from_chars` в i2pd;
- `user[:pass]@` разбирается до первого `/`, первое `:` отделяет
  пароль, `%` не раскодируется; IPv6 — `[::1]:8080`; путь/query
  игнорируются;
- `http_connect_request` — `CONNECT host:port HTTP/1.1`, `Host`,
  `Proxy-Authorization: Basic ...` при непустых user/pass
  (`CreateBasicAuthorizationString`, `HTTP.cpp:662`); base64 —
  стандартный, не I2P-алфавит;
- `socks5_*` — приветствие `05 01 00`, `CONNECT` с ATYP = доменное
  имя (`Socks5.h:160-175`), проверка метода `05 00`, ответ только по
  `REP == 0` (байт версии в ответе `CONNECT` i2pd не сверяет), длина
  хвоста по ATYP; имя длиннее 255 байт — ошибка; авторизации в SOCKS5
  нет (i2pd тоже: `TODO` в `Reseed.cpp:707`);
- `http_connect`/`socks5_connect` работают с любым
  `AsyncRead + AsyncWrite`, таймаут обмена — параметр, поэтому тесты
  гоняют их на `tokio::io::duplex` без сети.

`ReseedClient::with_proxy` держит `Option<ProxyUrl>`: TCP идёт на
первый адрес прокси (`*it.begin ()` в i2pd), `RESEED_CONNECT_TIMEOUT`
на коннект, `RESEED_EXCHANGE_TIMEOUT` на рукопожатие, затем тот же TLS
поверх туннеля (сертификат по-прежнему не проверяется).

Конфиг разбирает `reseed.proxy` при старте и на плохой URL отдаёт
`Error::Invalid` — это осознанное отличие от i2pd, который на каждом
запросе пишет `Reseed: Bad proxy url` и просто не делает reseed: у нас
битый конфиг отвергается целиком, как и остальные неверные значения
(`conf.rs`).

Тесты: `tests/reseed_proxy.rs` (+20: разбор URL с дефолтными портами,
userinfo, IPv6, плохие схемы/порты; точные байты CONNECT/SOCKS5;
Basic-авторизация; разбор ответов; успех/отказ/обрыв на
`tokio::io::duplex`), `tests/conf.rs` (+1 и переписанный
`unsupported_reseed_features_are_rejected` → `reseed_proxy_is_parsed_like_i2pd`
и отдельный `yggdrasil_is_rejected`). Фаззер
`fuzz/fuzz_targets/ReseedProxy.rs`: разбор URL и инварианты
`CONNECT`/SOCKS5/ответов на произвольных байтах. Прогон: 478 403
исполнения (2037 новых путей, 60 с), артефактов нет.

Не сделано: `meshnets.yggdrasil`, `reseed.yggurls`.

## Грепы следующей итерации

```sh
# NumericRange: где ещё остались насыщающие конверсии
grep -rn "unwrap_or(u16::MAX)\|unwrap_or(u32::MAX)\|unwrap_or(u8::MAX)\|unwrap_or(usize::MAX)" src | head -40
grep -rn "narrow_usize\|numeric::narrow" src | head -40
# вложенный garlic (итерация 42)
grep -n "eI2NPGarlic) return false" -B4 -A6 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp
grep -n "nested garlic" -B8 -A8 src/router_context.rs tests/router_context.rs
# SSU2 path response: восстановление max payload (итерация 41)
grep -n "AdjustMaxPayloadSize" -B4 -A20 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp
grep -n "max_payload_before_challenge\\|reset_window_to_min\\|max_payload_size" -A6 src/ssu2_engine.rs src/ssu2_session.rs
# reseed.proxy: валидация хоста (итерация 40)
grep -n "URL::parse" -A80 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/HTTP.cpp | head -100
grep -n "resolver.resolve (proxyUrl.host\|verb::connect" -B4 -A6 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Reseed.cpp
grep -n "fn validate_host\|BadHost\|fn http_connect_request" -A12 src/reseed_proxy.rs
# PeerTest на reserved-адрес (5d082222)
grep -n "IsInReservedRange" -B4 -A6 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp
grep -n "check_reserved\|ReservedCheck" -A6 src/ssu2_pool.rs
# профили пиров (следующая итерация): IsReal/IsUnreachable/IsLowRate
grep -n "class RouterProfile\|IsReal\|IsUnreachable\|IsLowRate\|GetLastUpdateTime\|SaveProfile" -A12 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Profiling.h
grep -n "RouterProfile::" -A40 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Profiling.cpp | head -120
grep -n "HasProfile\|GetProfile\|SaveProfiles\|profiles" -A8 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp | head -80
grep -rn "TODO(profiles)\|is_low_rate\|profil" src | head -40
# где профиль уже нужен: выбор floodfill и is_reachable
grep -n "NETDB_NUM_FLOODFILLS_THRESHOLD\|IsReal" -B4 -A8 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp
# reseed.proxy (итерация 38) — что сверять при доработках
grep -n "proxyUrl\|Socks5Handshake\|CreateBasicAuthorizationString" -A8 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Reseed.cpp
grep -n "fn parse_proxy\|fn http_connect\|fn socks5_connect" -A30 src/reseed_proxy.rs
```


# Итерация 2026-12-11 (45): `limits.zombies` и доля успешных сборок

45. **`limits.zombies` / `GetPreciseTunnelCreationSuccessRate`.**

До этого `ExpirationFacts::is_low_rate` был всегда `false`, а
`RouterConfig` не знал `limits.zombies`: сеть «зомби» не распознавалась,
и недостижимые RI не «оживали» (`NetDb.cpp:658-660`).

- `src/tunnel_pool.rs` — [`TunnelCreationStats`]: `TCSR_START_VALUE`
  (0.1 — начальные 10%), `TCSR_SMOOTHING_CONSTANT` (0.0005),
  `alpha = C + (1 - C) / ++attempts`, затем
  `rate = alpha * target + (1 - alpha) * rate` (1 для успеха, 0 для
  провала). Геттеры: точная доля в процентах, округлённая
  (`std::round`, как `GetTunnelCreationSuccessRate`), «обычное среднее»
  (`GetTotalTunnelCreationSuccessRate`), счётчики.
- Учёт ровно как `Tunnels::ManagePendingTunnels` (`Tunnel.cpp:842-896`):
  успех/провал ответа на build-запрос — в `handle_inbound_reply`/
  `handle_outbound_reply`; `Pending`, не дождавшийся ответа, — в
  `expire`. Установленный туннель, истёкший или проваливший
  `TunnelTest`, счётчики не трогает — это не провал **сборки**.
- `RouterConfig`/`RouterConfigBuilder::zombies` (`f64`, по умолчанию 0),
  `[limits] zombies` в `src/bin/common/conf.rs` и `i2pd.conf`.
  Не конечное значение (`nan`/`inf`) — `Error::Invalid`: иначе
  сравнение `rate < zombies` всегда ложно/истинно. У i2pd boost молча
  пропускает `nan` — осознанное отличие.
- `Router::expire_netdb` считает
  `is_low_rate = precise_rate < zombies`; без пула доля — начальные 10%,
  как у i2pd до первой сборки.

Тесты: `tests/tunnel_pool.rs` (+2: EWMA после успеха/провала, счёт
ровно один раз — ответ, таймаут, обычное истечение),
`tests/router.rs` (+1: порог 50% «оживляет» помеченные RI при 10
соединениях, чтобы `isOffline` не влиял; порог 0 — флаг остаётся),
`tests/conf.rs` (+3 проверки: дефолт, разбор `12.5`, `nan` → `Invalid`).

Не сделано: `checkIsReal` в `GetRandomRouter`/
`GetHighBandwidthRandomRouter`/`GetExploratoryNonFloodfill`
(`NetDb.cpp:1182/1227/1383`) — нужен стор профилей; вывод доли в
HTTP/webconsole (`GetTunnelCreationSuccessRate`) — webconsole ещё нет.

## Грепы следующей итерации

```sh
grep -n "TCSR_START_VALUE\|record_success\|record_failure\|precise_tunnel_creation_success_rate" -A10 src/tunnel_pool.rs
grep -n "zombies\|is_low_rate" -A8 src/router.rs src/config.rs src/netdb.rs src/bin/common/conf.rs
grep -n "checkIsReal\|GetProfile()->IsReal" -B6 -A10 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp
grep -n "class RouterProfile\|IsBad\|IsReal\|IsUnreachable" -A12 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Profiling.h
grep -n "UpdateRouterProfile\|GetRouterProfile" -B4 -A14 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp
grep -n "is_bad\|is_real\|is_unreachable" -A10 src/profiling.rs
grep -rn "TODO(profiles)" src | head -20
```

# Итерация 2026-12-11 (46): профили пиров в netDb — `checkIsReal`, `IsBad`, unreachable

46. **Профили пиров подключены к netDb и выбору хопов.**

До этого [`RouterProfile`] (`src/profiling.rs`) был только логикой:
netDb не хранил профили, `checkIsReal` и `IsBad` не действовали,
`NetDb::SetUnreachable` не синхронизировал пометку с профилем.

- `src/netdb.rs`:
  - `profiles: Mutex<HashMap<IdentHash, RouterProfile>>` рядом с
    `exploratory`; `lock_profiles` переживает `PoisonError` (статистика,
    не повод ронять роутер);
  - `update_profile(ident, now_s, update)` — `GetRouterProfile` +
    немедленное применение `UpdateRouterProfile`: создаёт профиль,
    выставляет `last_access_time`; `has_profile`, `profile_is_real`,
    `profile_is_unreachable` (только для существующего профиля, как
    `HasProfile && IsUnreachable`), `profile_is_bad` (профиль не создаёт:
    `IsBad` меняет счётчики и потребляет `rng`), `delete_obsolete_profiles`
    (`PEER_PROFILE_EXPIRATION_TIMEOUT` = 1.5 суток);
  - `set_unreachable(ident, unreachable, now_s)` — флаг RI **и** профиль
    (`NetDb.cpp:464-478`); внутренний `set_unreachable_flag` — только
    флаг, им пользуется `expire_router_infos`;
  - `expire_router_infos` учитывает неистёкшую пометку профиля
    (`NetDb.cpp:703-704`), поэтому RI помечается даже без флага;
  - `exploratory_non_floodfills_at_with_rate(..., check_is_real)` —
    фильтр `HasProfile && IsReal` (`NetDb.cpp:1383-1387`).
- `src/tunnel_peer_selector.rs` (`NetDbPeerSelector`):
  - `with_check_real(bool)` — `(!checkIsReal || IsReal)`
    (`NetDb.cpp:1182-1183,1227-1228`);
  - `with_success_rate(f64)` — точная доля для `IsBad`;
  - `select_hop` — до `TUNNEL_POOL_MAX_HOP_SELECTION_ATTEMPTS` (3)
    попыток, каждая — случайный кандидат; `IsBad` заставляет взять
    другого, а если клиентских кандидатов не осталось — фолбэк без
    `checkIsReal` (`tryClient`, `TunnelPool.cpp:577-600`). После
    попыток возвращается последний хоп, **даже если он `IsBad`** — как
    в i2pd (баг/квирк, см. `notes/i2pd-bugs.md` п. 32).
- `src/tunnel_pool.rs`:
  - `PeerProfileEvent::{BuildResponse{hop,ret}, NonReplied{hop,tunnel_length}}`,
    очередь `peer_events`, `take_peer_events`;
  - `handle_inbound_reply`/`handle_outbound_reply` — событие на каждый
    хоп только после успешного разбора ответа
    (`Tunnel::HandleTunnelBuildResponse`, `Tunnel.cpp:198-206`);
  - `expire` — `NonReplied` каждому хопу pending-туннеля
    (`Tunnels::ManagePendingTunnels`, `Tunnel.cpp:854-868`).
- `src/router_context.rs`:
  - `started_ms` + `set_started_ms` (синхронизируется в
    `Router::with_clock`), `uptime(now_ms)`,
    `tunnel_creation_success_rate()`, `check_is_real_for_tunnels(now_ms)`
    (доля < `NETDB_TUNNEL_CREATION_RATE_THRESHOLD` (10%) **и** uptime
    > 10 мин);
  - `apply_peer_event`/`apply_peer_events` — события пула пишутся в
    профили сразу; вызываются из `manage_tunnels` и обоих
    обработчиков build-ответов;
  - `manage_tunnels` передаёт селектору `check_is_real` (только для
    клиентского пула: exploratory зовёт `GetRandomRouter` с
    `clientTunnel = false`, `TunnelPool.cpp:582-585`) и точную долю;
  - `exploratory_non_floodfills` считает `checkIsReal` по доле (uptime
    i2pd здесь не проверяет, `NetDb.cpp:1383`).
- `src/router.rs` + транспорты: `TransportEvent::Established` получил
  `incoming: bool` (то же в `PoolEvent`/`Ssu2Event`,
  `install_session(..., incoming)` и `!session.outgoing` в SSU2).
  `profile.connected` зовётся для входящей сессии **любого**
  транспорта и для исходящей только NTCP2 (`Transports.cpp:965-1010`):
  исходящее SSU2 может идти через introducer'ы и прямой достижимости
  не доказывает. `set_unreachable(false)` — как `transports.IsConnected`.
  На тике вместе с `SaveUpdated` — `delete_obsolete_profiles`.

Тесты: `tests/netdb.rs` (+6: exploratory с `checkIsReal`, создание и
`last_access_time` профиля, синхронизация `set_unreachable`, пометка RI
профилем, устаревшая пометка не действует, удаление старых профилей),
`tests/tunnel_peer_selector.rs` (+2: `checkIsReal` отбрасывает пира без
истории; недавний отказ — `IsBad`, после истечения снова выбирается),
`tests/tunnel_pool.rs` (+3: события на каждый хоп принятого ответа,
ненулевой `ret` отказавшего хопа, `NonReplied` по таймауту),
`tests/router_context.rs` (+1: ответ на build доходит до профилей хопов),
`tests/router.rs` (+2: профиль делают реальным входящее SSU2 и
NTCP2, исходящее SSU2 — нет; устаревшие профили удаляются на тике).

Не сделано: повторное включение выключенного флудфилла в
`SetUnreachable` — `// TODO(floodfill)`; `m_LastEndpoint` SSU2;
`IsSlow`/фильтрация дальнего конца по транспортам.

`PersistProfiles`/`LoadProfiles` сделаны (`src/profiling.rs`):
`ProfileStore` пишет `datadir/peerProfiles/p<C>/profile-<base64>.txt`
(`p<C>` — первый символ base64, как `GetProfilesDir` в i2pd),
`RouterProfile::Load` отбрасывает файл с `lastupdatetimestamp` старше
`PEER_PROFILE_EXPIRATION_TIMEOUT`, а `NetDb::persist_profiles` повторяет
`PersistProfiles` (`:1320` по `lastPersistTime`, затем выброс из памяти
неактивных дольше `max(lastUpdate,lastAccess)+1320`). Тики — отдельные,
как `NetDb::Manage`: persist каждые `1500 + rng()%900` с, удаление
устаревших каждые `5400 + rng()%2400` с (`NetDb.cpp:175-212`);
`Router::drop` зовёт `save_profiles` (`SaveProfiles`, только `IsUseful`).
`persist.profiles` (`Config.cpp:385`, дефолт `true`) выключает только
запись. Тесты: `tests/profiling.rs`, `tests/netdb.rs`, `tests/conf.rs`;
фаззер `ProfileIni`.

## Грепы следующей итерации

```sh
grep -n "SetUnreachable\|HasProfile.*IsUnreachable\|IsReal" -B4 -A10 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp
grep -n "UpdateRouterProfile\|TunnelBuildResponse\|TunnelNonReplied" -B4 -A8 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Tunnel.cpp
grep -n "fn update_profile\|fn profile_is_\|fn delete_obsolete_profiles\|fn set_unreachable" -A12 src/netdb.rs
grep -n "check_is_real\|profile_is_bad\|with_success_rate" -A8 src/tunnel_peer_selector.rs src/router_context.rs
grep -n "PeerProfileEvent\|peer_events" -A6 src/tunnel_pool.rs src/router_context.rs
grep -rn "TODO(fs)\|PersistProfiles\|peerProfiles" src /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Profiling.cpp | head -20
# следующий шаг: ssu2.mtu4/6 + GetMTU
grep -n "GetMTU\|mtu4\|mtu6" -B4 -A10 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Transports.cpp
```

# Итерация 2026-12-11 (47): `ssu2.mtu4`/`ssu2.mtu6`, `GetMTU`/`GetMaxMTU`

47. **MTU SSU2-адреса: автоопределение и `ssu2.mtu4/6`.**

До этого `ssu2.mtu` в нашем RI всегда был 0, а `m_MaxPayloadSize`
считался от `SSU2_MAX_PACKET_SIZE`; `ssu2.mtu4`/`ssu2.mtu6` из конфига
не читались. i2pd же определяет MTU интерфейса по локальному
`address4`/`address6` и урезает им пакеты сессии.

- `src/net_mtu.rs` (новый):
  - `InterfaceMtu` + `SystemInterfaceMtu` — `getifaddrs` +
    `ioctl (SIOCGIFMTU)` (`GetMTUUnix`, `util.cpp:540-593`), на не-unix
    — фолбэки;
  - `max_mtu_v6` — `GetMaxMTU` (`util.cpp:660-673`): Hurricane Electric
    (`2001:470::/32`, `2600:70ff::/32`) → 1480, иначе 1500;
  - `ssu2_local_mtu(config_mtu, local, detect)` — чистый расчёт MTU
    адреса: `0` — детект, v6 дополнительно `min(GetMTU, GetMaxMTU)`,
    кламп `[1280, 1500]` (`SSU2.cpp:169-200`);
  - `MTU_FALLBACK_V4 = 620`, `MTU_FALLBACK_V6 = 1280`,
    `MTU_MIN/MTU_MAX = 1280/1500`, `clamp_mtu`.
  - Вся арифметика в `i32`, как в i2pd: `GetMTU`/`GetMaxMTU` возвращают
    `int`, конфиг — `uint16_t` (расширяется без потерь). Наружу — `u32`
    уже после клампа.
- `src/config.rs`:
  - `RouterConfig::{ssu2_mtu4, ssu2_mtu6, mtu_source}`,
    `RouterConfigBuilder::{ssu2_mtu, mtu_source}` (по умолчанию
    `SystemInterfaceMtu`);
  - `build_router_info` считает MTU на семейство
    (`ssu2_family_mtu`) и кладёт в `ssu->mtu` **всех** SSU2-адресов
    семейства (`RouterContext::SetMTU`, `RouterContext.cpp:1085-1098`);
  - семейство адреса — по `advertise`, иначе по `bind`; детект — по
    первому не-unspecified `bind` этого семейства (i2pd
    `SetLocalAddress(address4/6)`), без него работает только явный
    `ssu2.mtu4/6` (`Transports.cpp:288-296`, `:317-326`).
- `src/ssu2_pool.rs`:
  - `Ssu2Local` хранит `mtu4`/`mtu6`, разобранные из своего RI (i2pd
    `FindLocalAddress ()` → `addr->ssu->mtu`);
  - `session_mtu(ipv6, remote_mtu)` — `AdjustMaxPayloadSize`
    (`SSU2Session.cpp:2987-3004`): свой MTU (0 → 1500), затем MTU
    собеседника, если меньше, затем кламп `[1280, 1500]`;
  - `max_payload_for(ipv6, remote_mtu)` — payload = MTU − IP-заголовок
    (20/40) − 8 − 32;
  - `handshake_config(ipv6, mtu)` — handshake-пакеты тоже считаются от
    реального MTU (`SendSessionRequest` использует `m_MaxPayloadSize`);
  - `start_incoming` — только свой MTU (собеседник ещё неизвестен,
    `SSU2.cpp:777-780`); `start_connect` — MTU из SSU2-адреса
    собеседника; `accept_remote_router_info` — пересчёт после
    `RouterInfo` в `SessionConfirmed` (`SetRemoteIdentity` →
    `AdjustMaxPayloadSize`, `SSU2Session.cpp:1446-1451`);
  - `session_max_payload(ident)` — геттер для тестов
    (`GetMaxPayloadSize`, `SSU2Session.h:307`);
  - `check_session_confirmed_router_info` теперь отдаёт ещё и MTU
    адреса собеседника.
- `src/ssu2_conn.rs`/`src/ssu2_engine.rs`:
  `Ssu2Connection::adjust_max_payload` и
  `Ssu2DataSession::adjust_max_payload` — как `AdjustMaxPayloadSize ()`
  без аргумента: пересчитывают и обычный размер, и базу восстановления
  после `Path Challenge`.
- `src/bin/common/conf.rs`/`main.rs`: секция `[ssu2]` получила `mtu4`/
  `mtu6` (`u16`, default 0), они пробрасываются в
  `RouterConfigBuilder::ssu2_mtu`.

Тесты: `tests/net_mtu.rs` (8: границы = размеры пакетов, кламп,
`GetMaxMTU` для HE и соседних префиксов, явный MTU без детекта,
кламп явного, фолбэк v4 620 → 1280, v6 `min` с `GetMaxMTU`,
`SystemInterfaceMtu` на неназначенном адресе), `tests/config.rs` (+9:
MTU из конфига, отсутствие `mtu` без конфига/локального адреса, детект
по bind, фолбэк 620 → 1280, кламп конфига, `GetMaxMTU` для v6, MTU на
все адреса семейства, `mtu=` в RI только при `< 1500`), `tests/conf.rs`
(+3: default 0, разбор `mtu4/mtu6`, `70000` → ошибка разбора),
`tests/ssu2_pool.rs` (+6: MTU из своего RI, `session_mtu` с MTU
собеседника и клампом, без своего MTU, payload с заголовками v4/v6,
инициатор урезает payload по RI собеседника, ответчик — по
`SessionConfirmed`), `tests/ssu2_engine.rs` (+1: `adjust_max_payload`
перезаписывает урезание `Path Challenge`, и `Path Response` не
возвращает старое значение).

Не сделано: `RouterContext.cpp:597` (пересчёт MTU v6 при смене host на
Yggdrasil) — появится вместе с Yggdrasil; Windows-ветка `GetMTU`
(`GetAdaptersAddresses`) не переносится — на не-unix фолбэк; MTU для
`meshnets.yggdrasil`/`ntcp2proxy`.

Баг i2pd: `GetMTUUnix` передаёт в `ioctl` неинициализированный `ifreq`
(`notes/i2pd-bugs.md` п. 33).

## Грепы следующей итерации

```sh
grep -n "GetMTU\|GetMaxMTU\|SetMTU\|AdjustMaxPayloadSize\|FindLocalAddress" -B6 -A14 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/util.cpp \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2.cpp \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp
grep -n "ssu2.mtu\|mtu4\|mtu6" -B4 -A10 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Transports.cpp
grep -n "fn ssu2_family_mtu\|fn endpoint_is_ipv6\|ssu2_mtu" -A20 src/config.rs
grep -n "fn session_mtu\|fn max_payload_for\|fn mtu\b\|fn handshake_config" -A16 src/ssu2_pool.rs
grep -rn "adjust_max_payload\|max_payload_before_challenge" -A8 src/ssu2_conn.rs src/ssu2_engine.rs
grep -rn "Yggdrasil\|UpdateNTCP2V6Address" -A12 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp
```

# Итерация 2026-12-12 (48): Yggdrasil — адрес в RI, mesh-классификация, NTCP2 по mesh

## План

Эталон:

- `util.cpp:675-684` — `IsYggdrasilAddress`: IPv6, первый байт `0x02`/`0x03`;
- `util.cpp:700-790` — `GetLocalIPV6Address`/`GetYggdrasilAddress`:
  первый подходящий адрес из `getifaddrs`;
- `RouterInfo.cpp:360-392`, `:1140-1160` — published NTCP2-v6 с
  Yggdrasil-host попадает в `eNTCP2V6Mesh`, а не в `eNTCP2V6`;
  `IsV6()`/`IsPublished(false)` mesh **не** считают;
- `RouterInfo.cpp:677-743`, `:951-971`, `:1020-1052` — отдельный слот
  `eNTCP2V6MeshIdx` (`AddNTCP2Address`, `EnableMesh`/`DisableMesh`,
  `GetYggdrasilAddress`);
- `RouterContext.cpp:1055-1098` — `SetSupportsMesh`:
  `AddNTCP2Address(..., port)`; `RouterContext.cpp:1100-1114` —
  `UpdateNTCP2V6Address` по ygg/v6;
- `Transports.cpp:327-338` — `meshnets.yggdrasil` +
  `meshnets.yggaddress`, `SetLocalAddress` только у NTCP2;
  `:1568-1600` — проверка адреса (`IsLocalAddress`) и
  `SetSupportsMesh`/`PublishNTCP2Address`;
- `Config.cpp:399-400`, `:295-300` — ключи `meshnets.*`, `reseed.yggurls`;
- `NTCP2.cpp:1090-1102` — выбор адреса в `SessionConfirmed`: ygg →
  `GetYggdrasilAddress`, сравнение host по 7 байтам **после** первого;
- `Transports.cpp:648-660` — `eNTCP2V6Mesh` не фильтруется
  `IsInReservedRange` (ygg reserved, но нужен).

Сделано в этой итерации:

- `net_util::is_yggdrasil_address(IpAddr)` — публичное зеркало
  `IsYggdrasilAddress`;
- `net_iface`: шов `InterfaceAddresses` + `SystemInterfaceAddresses`
  (`getifaddrs`, первый `0200::/7`) — автоопределение
  `meshnets.yggaddress`, как `GetYggdrasilAddress`;
- `I2PAddress::supported_transports` классифицирует published NTCP2-v6
  с ygg-host как `NTCP2_V6_MESH`; `RouterInfo::{is_mesh,
  ntcp2_v6_mesh_address}`, `ntcp2_v6_address` mesh **не** отдаёт;
- `RouterConfig::yggdrasil_address` (и `conf::Config::{yggdrasil,
  yggdrasil_address}`) публикует дополнительный NTCP2-адрес (порт
  NTCP2-endpoint'а) и не дублирует уже опубликованный ygg-адрес;
- NTCP2 pool: адрес в `SessionConfirmed` выбирается по ygg-признаку
  удалённого endpoint'а; host ygg сравнивается по 7 байтам после
  первого (как `memcmp (data+1, ..., 7)`);
- `[meshnets] yggdrasil/yggaddress` в конфиге; при `ipv4 = false`
  NTCP2-listener биндится на `[::]`, если mesh включён (i2pd
  `NTCP2.cpp:1849-1852`), а `address6` остаётся только для публикации;
- входящие с ygg не режет `reservedrange`
  (`ntcp2_pool::accepts_incoming_ip`, i2pd `NTCP2.cpp:2075-2076`);
  исходящий `find_ntcp2_address` предпочитает обычный адрес mesh'у
  (`Transports.cpp:608-660`).

Тесты и фаззинг:

- `tests/net_util.rs` — границы `0200::/7` и IPv4;
- `tests/net_iface.rs` — порядок интерфейсов, `IsLocalAddress`;
- `tests/router_info.rs` — mesh-классификация, раздельные слоты,
  `IsV6`/`IsPublished(false)` без mesh;
- `tests/ntcp2_pool.rs` — ygg в `SessionConfirmed` (7 байт после
  первого), mesh-only RI для обычного v6, `accepts_incoming_ip`;
- `tests/config.rs` — публикация mesh-адреса, дубликат, ошибки;
- `tests/conf.rs` — `[meshnets]`, `reseed.yggurls`;
- `fuzz/fuzz_targets/RouterInfo.rs` — разбор RI + behavior assert'ы
  классификации (2 058 523 + 671 236 исполнений после правки, 8 567
  новых путей суммарно, артефактов нет); `Conf` — 223 640 + 180 076
  исполнений без артефактов.

Замечено в i2pd: mesh-адрес получает глобальный `port` вместо
`ntcp2.port` (`notes/i2pd-bugs.md`, п. 34). У нас публикуется реальный
порт listener'а — сознательное расхождение, чтобы адрес был достижим.

Не сделано (следующая итерация):

- `reseed.yggurls`/`YggdrasilRequest` (`Reseed.cpp:106-165`,
  `:837-895`): plain HTTP без TLS, фильтр resolved-адресов по ygg,
  общий список с `reseed.urls`; конфиг пока отвергает непустой
  `reseed.yggurls` при `meshnets.yggdrasil = true`;
- ygg-only роутер (`ipv4 = ipv6 = false`): i2pd биндит NTCP2 на ygg и
  выключает SSU2 (`Transports.cpp:1656`); у нас пока требуется
  `ipv4 || ipv6`;
- второй NTCP2-listener под ygg, когда `ipv4 = true`: один пул держит
  один listener, поэтому ygg-входящие идут только при v6-listener'е;
- mesh при `ntcp2.enabled = false`: i2pd создаёт NTCP2-сервер из-за
  `SupportsMesh` (`Transports.cpp:219-249`) и публикует адрес, у нас
  конфиг требует `ntcp2` (следствие одного listener'а);
- `UpdateNTCP2V6Address` для `ntcp2.addressv6` (в i2pd host меняется
  после старта) и пересчёт MTU v6 при смене host
  (`RouterContext.cpp:597`).

## Грепы следующей итерации

```sh
grep -n "yggurls\|YggdrasilRequest\|ReseedFromServers\|GetYggdrasilAddress" -B8 -A25 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Reseed.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Config.cpp
grep -n "IsYggdrasilAddress\|SupportsMesh\|IsLocalAddress" -B6 -A14 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Transports.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp
grep -n "fn bootstrap\|struct ReseedOptions\|trait ReseedSource\|fn one_round" -A30 src/reseed.rs
grep -n "struct ReseedClient\|fn fetch\|redirect" -A25 src/reseed/client.rs
grep -n "is_yggdrasil" -B4 -A10 src/net_util.rs src/net_iface.rs src/router_info_address.rs
```

# Итерация 2026-12-12 (49): reseed через Yggdrasil (`reseed.yggurls`)

## План

Эталон:

- `Reseed.cpp:55-97` — `Bootstrap`: `reseed.file` (URL только с
  `https://`), иначе `reseed.zipfile`, иначе `ReseedFromServers` с
  паузой 30 с и общим бюджетом 180 с;
- `Reseed.cpp:106-165` — `ReseedFromServers`: HTTPS-список только при
  `ipv4 || ipv6`, Yggdrasil — при `meshnets.yggdrasil` **и** найденном
  локальном адресе, списки объединяются, `min(total, 10)` попыток,
  случайный индекс по сумме, неудачный сервер вычёркивается;
- `Reseed.cpp:623-835` — `HttpsRequest`/`ReseedRequest`: TLS без
  проверки сертификата, `reseed.proxy`, прямой коннект перебирает
  DNS-ответ с фильтром `SupportsV4`/`SupportsV6`/`SupportsMesh`,
  `GET` полного URL, `Host` без порта, редиректы 301/302/307;
- `Reseed.cpp:837-895` — `YggdrasilRequest`: схема принудительно
  `http`, порт по умолчанию 80, resolved-адрес должен быть
  `0200::/7` и `SupportsMesh()`, таймаут коннекта
  `2 * RESEED_CONNECT_TIMEOUT`, `reseed.proxy` не используется;
- `HTTP.cpp:99-201`, `:252-275` — `URL::parse`/`URL::to_string`:
  схема/порт/userinfo/IPv6-скобки в request-target;
- `Config.cpp:295-300` — дефолтный `reseed.yggurls` из четырёх
  ygg-серверов.

Сделано:

- `ReseedOptions::yggurls`; `conf` читает `reseed.yggurls` всегда (без
  `Unsupported`) и подставляет дефолт i2pd
  (`DEFAULT_YGG_RESEED_URLS`), гейт — `SupportsMesh()` на стороне
  reseed'а, как в `Reseed.cpp:119-127`;
- `ReseedCandidates` — чистая state machine объединённого списка:
  HTTPS-серверы всегда, Yggdrasil — только при `supports_mesh`,
  `attempts = min(len, 10)`, `take_at` удаляет выбранный сервер;
- `bootstrap`/`reseed_from_servers`/`one_round` получили
  `supports_mesh`; `one_round` приклеивает `i2pseeds.su3` без
  добавления `/` (`reseedUrl += "i2pseeds.su3"`, `Reseed.cpp:140`);
- `src/reseed/https.rs` → `src/reseed/client.rs`:
  `HttpsReseedSource` заменён на `ReseedClient`, который по флагу
  `secure` выбирает `https_request`/`yggdrasil_request`
  (`isHttps` в `ReseedFromSU3Url`), общий `finish` для 200 и редиректов
  с переключением HTTPS ↔ Yggdrasil по префиксу `Location`;
- Yggdrasil: plain TCP, только `0200::/7` при mesh, коннект
  `2 * RESEED_CONNECT_TIMEOUT`, без прокси, порт по умолчанию 80;
- `reseed_http::build_get_request`: полный URL в request-target,
  принудительная схема, `user[:pass]@`, IPv6-литерал в скобках,
  явный порт из исходной строки (`explicit_port`, чтобы `:80` у
  `http://` не терялся при смене схемы), `Host` без порта,
  `User-Agent: Wget/1.11.4`;
- `reseed_http::bare_host` снимает скобки IPv6 для DNS/TLS/прокси:
  `url::Url::host_str ()` отдаёт `[200::1]`, а `getaddrinfo`,
  `ServerName` и `CONNECT`/SOCKS5 ждут адрес без скобок;
- `ReseedSupport { v4, v6, mesh }` — прямой коннект пропускает
  адреса чужих семейств и unspecified (`Reseed.cpp:735-744`); в
  `common` набор считается по опубликованным listen-endpoint'ам и
  `yggdrasil_address`, как `RouterInfo::UpdateSupportedTransports`;
- `ReseedSource::fetch (url, secure, follow_redirect)` — способ
  доставки выбирает вызывающий, а не схема URL.

Тесты и фаззинг:

- `tests/conf.rs` — дефолтный `yggurls` совпадает с i2pd (4 записи),
  `yggurls` разбираются при mesh и хранятся без mesh, не смешиваются
  с `urls`;
- `tests/reseed.rs` — гейт `ReseedCandidates` по mesh, лимит 10
  попыток, удаление выбранного, `take_at` вне диапазона; ygg-URL
  используется только при mesh (и получает нужный хвост);
  `ReseedSupport::supports` для v4/v6/ygg/unspecified; HTTPS-список
  идёт `secure`, даже если в URL `http://`;
- `tests/reseed_http.rs` — полный URL с портом, скобки IPv6,
  userinfo, query/fragment, `explicit_port` (в т.ч. `:80` при
  принудительном `https`), `bare_host`;
- `tests/config.rs` — `ReseedSupport::for_router`: неопубликованный
  endpoint не включает семейство, ygg-адрес считается mesh, а не
  обычным v6;
- фаззер `ReseedServers` (новый) — 994 080 исполнений после добавления
  проверок `ReseedSupport`, 177 новых путей; инварианты: без mesh нет
  Yggdrasil-серверов, `attempts = min(len, 10)`, неудачный `take_at`
  не меняет список, сервер не выдаётся дважды, `secure`
  соответствует списку, `supports` фильтрует v4/v6/ygg/unspecified.
  Артефактов нет;
- фаззер `ReseedHttp` — 188 283 исполнения, 4 640 новых путей;
  добавлена проверка `build_get_request` и `bare_host` на любом
  разобравшемся URL. Артефактов нет;
- фаззер `Conf` — 141 547 исполнений, 2 023 новых пути; артефактов
  нет.

Отличие от i2pd: `reseed`-URL разбирает `url::Url`, а не
`i2p::http::URL`; `url` нормализует путь (`https://host` → `/`) и
IDN/percent-encoding, поэтому request-target может отличаться на
URL без пути и с не-ASCII. Явный порт сохранён отдельно
(`explicit_port`), потому что `Url::port ()` теряет порт, равный
дефолту схемы.

Не сделано (следующая итерация):

- ~~ygg-only роутер (`ipv4 = ipv6 = false`)~~ — сделано в
  итерации 50;
- ~~второй NTCP2-listener под ygg, когда `ipv4 = true`~~ — сделано в
  итерации 50 (`Ntcp2Pool` принимает несколько listener'ов);
- ~~mesh при `ntcp2.enabled = false`~~ — сделано в итерации 50;
- `UpdateNTCP2V6Address` для `ntcp2.addressv6` (в i2pd host меняется
  после старта) и пересчёт MTU v6 при смене host
  (`RouterContext.cpp:597`);
- live-проверка reseed через настоящий Yggdrasil-сервер.

## Грепы следующей итерации

```sh
grep -n "SupportsMesh\|SetSupportsMesh\|transports.size\|yggdrasil" -B10 -A20 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Transports.cpp
grep -n "UpdateNTCP2V6Address\|SetSupportsV6\|SetSupportsV4" -B6 -A30 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp
grep -n "yggdrasil_address\|bind_transport_sockets\|ipv4" -A20 src/bin/common/main.rs
grep -n "yggdrasil\|ntcp2_v6_mesh" -B4 -A12 src/config.rs
grep -n "listener\|accepts_incoming_ip" -B6 -A18 src/ntcp2_pool.rs
grep -rn "ReseedSupport\|bare_host\|explicit_port" -B3 -A12 src/reseed.rs src/reseed/client.rs src/reseed_http.rs
```

# Итерация 2026-12-12 (50): несколько NTCP2-listener'ов, ygg-only роутер

## План

Эталон:

- `Transports.cpp:219-249` — NTCP2-сервер создаётся при
  `enableNTCP2 || SupportsMesh ()`; SSU2 — только при `enableSSU2`;
- `Transports.cpp:1568-1700` — `InitTransports`: проверка
  `meshnets.yggaddress`, `SetSupportsV6/V4/Mesh`, публикация
  NTCP2/SSU2-адресов, `ssu2` по умолчанию выключается при
  `!ipv4 && !ipv6`, `SetStatus (eRouterStatusMesh)` для ygg-only;
- `NTCP2.cpp:1802-1866` — `NTCP2Server::Start` создаёт acceptor на
  каждый **опубликованный** NTCP2-адрес: v4 при `IsV4`, v6 при
  `IsV6() && (SupportsV6() || SupportsMesh())`; v6 всегда
  `v6_only(true)` + `reuse_address(true)`, bind — `address6` (если нет
  mesh), иначе ygg-адрес (если нет `SupportsV6`), иначе `[::]`;
- `RouterContext.cpp:100-200` — `NewRouterInfo`: v4-адрес при
  `ipv4` (`address4` при `nat = false`, иначе `host`), v6-адрес при
  `ipv6` (`address6`, `host` — только при `!ipv4`), отдельный
  mesh-адрес;
- `RouterContext.cpp:250-260` — `SelectRandomPort`: `[9111, 30777)`
  без `IsPortInReservedRange` (`util.cpp:686-701`);
- `RouterContext.cpp:1100-1114` — `UpdateNTCP2V6Address` вызывается
  при смене адреса на ходу (в том числе из `Daemon`).

Сделано:

- `Ntcp2Pool::listen` можно вызывать несколько раз: пул хранит
  `Vec<JoinHandle<()>>`, все acceptor'ы кормят общую карту сессий
  (`m_NTCP2Acceptor`/`m_NTCP2V6Acceptor`, `NTCP2.cpp:1828-1858`);
- `src/net_bind.rs` (`bind_tcp`): `IPV6_V6ONLY` + `SO_REUSEADDR` для
  v6 через `socket2` — без этого `std::net::TcpListener::bind` на
  `[::]` занимает IPv4-адреса (Linux `bindv6only = 0`) и второй
  listener на `0.0.0.0` того же порта падает с `EADDRINUSE`
  (`NTCP2.cpp:1834-1836`);
- `bind_transport_sockets` (`src/bin/common/main.rs`) поднимает v4-,
  v6- и mesh-acceptor'ы по правилам `NTCP2.cpp:1802-1866`; SSU2 не
  слушается у ygg-only роутера (`Transports.cpp:1655-1657`);
- `conf::Config::advertise_v4`/`advertise_v6` — раздельная публикация
  семейств (`RouterContext.cpp:138-180`); `advertise` оставлен для
  SSU2 (одно семейство, как раньше);
- `conf::Config::selected_port` + `net_util::select_random_port` /
  `is_reserved_port`: при `port = 0` один случайный порт используется
  всеми listener'ами и адресами RI (`SelectRandomPort`,
  `RouterContext.cpp:104-105`), иначе v4/v6 получали бы разные
  эфемерные порты, а mesh-адрес расходился бы с реальным bind;
- ygg-only роутер (`ipv4 = ipv6 = false` + `meshnets.yggdrasil`)
  разрешён; `ntcp2.enabled = false` больше не запрещает mesh —
  NTCP2-сервер создаётся из-за `SupportsMesh` (`Transports.cpp:219`);
- если транспортов не осталось совсем (mesh включён, но адрес не
  найден), бинарник падает с внятной ошибкой вместо «пустого»
  роутера; i2pd в этом случае просто ничего не слушает.
- `host` для IPv6 проверяется только при `ipv4 = false && ipv6 = true`:
  при ygg-only он не используется (`RouterContext.cpp:150-180`).

Тесты и фаззинг:

- `tests/net_bind.rs` (новый): v4 и v6-listener'ы на одном порту,
  v6-сокет не принимает v4-mapped соединение;
- `tests/ntcp2_pool.rs`: `pool_accepts_on_two_listeners` — два
  listener'а (`127.0.0.1` и `[::1]`) дают две сессии в одном пуле;
- `tests/conf.rs`: mesh без `ntcp2.enabled`, ygg-only, разделение
  `advertise_v4`/`advertise_v6` (включая `host` только при
  `!ipv4`), `published = false` скрывает оба семейства, `port = 0`
  заменяется случайным I2P-портом;
- `tests/config.rs`: RI с двумя опубликованными NTCP2-адресами
  (v4 + v6);
- фаззер `Ntcp2Accept` (новый) — 2 463 669 исполнений, 1 292 новых
  пути; инварианты: `accept_reserved` пропускает всё, Yggdrasil
  проходит всегда, остальной reserved отвергается, результат равен
  `!IsInReservedRange || IsYggdrasilAddress`. Артефактов нет;
- фаззер `Conf` — 120 126 исполнений, 2 300 новых путей; добавлены
  проверки ygg-only, `selected_port` и `advertise_v4`/`advertise_v6`.
  Артефактов нет.

Живая проверка: `cargo run --bin common` с `ipv4 = ipv6 = true`,
`address4 = 127.0.0.1`, `address6 = ::1`, `ssu2.enabled = false`
поднял оба listener'а на одном случайном порту (`127.0.0.1:18901`,
`[::1]:18901`) и собрал RI.

Баг i2pd: новых нет; случай «mesh-порт ≠ порт acceptor'а» уже описан
в `notes/i2pd-bugs.md` п. 34 (у нас mesh публикуется с реальным портом
NTCP2-listener'а).

Не сделано (следующая итерация):

- `ntcp2.addressv6` (`Transports.cpp:1645-1650`,
  `RouterContext.cpp:165-172`) — отдельный host для v6-адреса;
- `UpdateNTCP2V6Address` при смене локального адреса на ходу и
  пересчёт MTU v6 (`RouterContext.cpp:1100-1114`, `:597`); у нас адрес
  фиксируется на старте;
- mesh при `ntcp2.enabled = false` и `ipv4 = true`: мы добавляем в RI
  лишний **неопубликованный** v6-NTCP2-адрес (в i2pd его нет — только
  mesh), потому что `ListenEndpoint` не умеет «listener без адреса в
  RI»;
- `PublishNTCP2Address` в i2pd создаёт acceptor на каждый
  опубликованный адрес; у нас один listener на семейство, поэтому
  несколько `ntcp2.port` в одном RI не моделируются;
- live-проверка mesh: нужен Yggdrasil-интерфейс (в netns-лаборатории
  его нет).

## Грепы следующей итерации

```sh
grep -n "ntcp2.addressv6\|UpdateNTCP2V6Address\|UpdatePort\|UpdateAddress" -B8 -A30 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Transports.cpp \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp \
  /home/u_uu/Documents/o/code/c/I2PD/daemon/Daemon.cpp
grep -rn "yggdrasil_address\|advertise_v6\|selected_port" -B3 -A12 src/config.rs src/bin/common/conf.rs
grep -n "pub fn listen\|listeners" -B6 -A20 src/ntcp2_pool.rs
grep -rn "bind_tcp\|IPV6_V6ONLY" -B4 -A12 src/net_bind.rs tests/net_bind.rs
```

# Итерация 2026-12-12 (51): свежий timestamp своего RI и троттлинг build-сообщений

## План

Продолжение разбора причин бана (`notes/ban-reasons.md`):

- наш RI публикуется каждые 39 мин ±105 с, но timestamp в нём не
  обновлялся вообще (RI собирался один раз в `RouterContext::new`);
  через `NETDB_MIN_EXPIRATION_TIMEOUT` (90 мин) собеседники считают его
  старым и рвут `SessionConfirmed`;
- входящие `ShortTunnelBuild`/`TunnelBuild`/`VariableTunnelBuild` не
  троттлились, хотя i2pd пропускает их через `I2NPMessagesHandler`
  (по словам `orignal`, Java банит за поток транзитных запросов).

Эталон:

- `RouterContext.cpp:1127-1132` — `UpdateTimestamp`: пересборка RI, если
  `ts > m_LastUpdateTime + ROUTER_INFO_UPDATE_INTERVAL` (30 мин,
  `RouterContext.h:34`);
- `RouterContext.cpp:1443-1457` — `HandleInitialPublishTimer`: пока RI не
  достижим ни одним транспортом, публикация не начинается, только
  `UpdateTimestamp` + `ScheduleInitialPublish`;
- `RouterContext.cpp:1465-1490` — `HandlePublishTimer`: `UpdateTimestamp`
  перед публикацией;
- `I2NPProtocol.h:300-302`, `I2NPProtocol.cpp:526-573` —
  `I2NPMessagesHandler`: окно 500 мс, до 5 пропущенных сверх первого,
  больше 1000 отброшенных — принудительный сброс окна; счётчик живёт в
  `NTCP2Session`/`SSU2Session` (`NTCP2.h:248`, `SSU2Session.h:405`).

Сделано:

- `Router::refresh_own_ri_if_due` + `RI_UPDATE_INTERVAL_SECS`:
  `RouterContext::rebuild_own_ri_at(now_ms)` перед каждой публикацией,
  если timestamp RI старше 30 минут. Сравнение строгое, как в i2pd
  (`ts > last + interval`), — на границе окна RI не пересобирается;
- `RouterContext::rebuild_own_ri_at` — шов для часов роутера: без него
  пересборка брала системное время и тесты с `FakeClock` не могли
  проверить окно;
- просроченный RI на границе 90 минут теперь не отправляется: интервал
  публикации (39 мин) меньше 30-минутного окна обновления, поэтому
  каждый `DatabaseStore` несёт timestamp не старше 30 минут.

- `src/i2np_throttle.rs` — `TunnelBuildThrottle` (чистая структура, время
  передаёт вызывающий) + `is_throttled_build`;
- `Router` держит `HashMap<IdentHash, TunnelBuildThrottle>`: счётчик на
  сессию, сбрасывается на `Established`, удаляется на `Disconnected`
  (в i2pd `I2NPMessagesHandler` — поле сессии);
- троттлятся ровно три типа build-сообщений; ответы
  (`*TunnelBuildReply`) проходят без счётчика — их ждёт наш пул.

Проверка `IsReachableBy (eAllTransports)` из `HandleInitialPublishTimer`
отдельно не нужна: у i2pd локально собранный RI считается достижимым по
любому добавленному адресу, даже неопубликованному
(`RouterInfo::AddNTCP2Address`/`AddSSU2Address`, `RouterInfo.cpp:724-740`,
`:823-836`), а `RouterConfigBuilder::build` требует хотя бы один
listen-endpoint — адрес в RI есть всегда. Это записано комментарием в
`publish_own_ri_at`.

Тесты и фаззинг:

- `tests/i2np_throttle.rs` (новый): первое сообщение всегда проходит,
  окно пропускает 1 + 5, строгая граница `ts > last + 500` (после Drop
  `last` сдвигается), число отброшенных репортится при сбросе окна,
  принудительный сброс после >1000 отброшенных, независимые счётчики
  сессий, список троттлящихся типов;
- `tests/router.rs`:
  `publish_refreshes_stale_own_router_info_timestamp` — timestamp в
  `DatabaseStore` не меняется ровно на 30 минутах и обновляется на
  миллисекунду позже;
  `incoming_tunnel_builds_are_throttled_per_session` — 6 сообщений
  проходят, 7-е отбрасывается, `Established` открывает новое окно,
  через 501 мс окно снова открыто;
- фаззер `TunnelBuildThrottle` (новый) — произвольная последовательность
  моментов времени; behavior assert'ы: не больше 1 + 5 пропусков в окне,
  `Drop` только после исчерпания пропусков и без «долга» по логу, после
  сброса — `Forward`. Первый прогон (`stat::new_units_added: 405`)
  нашёл вход `[255,3,0,...]`: он моделировал **откат** времени, чего
  `GetMonotonicMilliseconds` не делает. Исправлено не в библиотеке, а
  по правилу «один в один»: библиотека теперь берёт монотонное время
  (`Clock::now_monotonic_ms` → `timestamp::monotonic_ms`, как
  `steady_clock` в i2pd), интервал складывается `wrapping_add`, как
  `uint64_t` в C++, а фаззер отображает вход в ближайшую неубывающую
  последовательность и повторяет условие `!last || ts > last + 500`
  буквально. Повторный прогон: 3 232 793 исполнений, 179 новых путей,
  `peak_rss_mb: 421`, артефактов нет. Отдельный тест
  `zero_timestamp_keeps_window_closed` фиксирует квирк i2pd:
  `m_LastTunnelBuildMessageTimestamp == 0` = «сообщений не было».

Не сделано (следующая итерация):

- пометка `Duplicated` и «старый RI» в `SessionConfirmed`
  (`NTCP2.cpp:1074-1087`, `SSU2Session.cpp:1401-1413`): нужен шов
  доступа пулов к timestamp'ам netDb и профилям;
- `SetReachable`/`SetUnreachable` через SSU2 peer test (`RouterContext.cpp:361-376`,
  `SSU2OutOfSession.cpp:138-166`) — caps `R`/`U` и публикация реального
  внешнего адреса (NAT/UPnP или peer test — решение до кода);
- `HandlePublishTimer` не публикует при `m_IsHiddenMode` /
  `IsLimitedConnectivity` — у нас нет ни hidden-режима, ни статусов
  роутера.

## Грепы следующей итерации

```sh
grep -n "UpdateTimestamp\|HandleInitialPublishTimer\|HandlePublishTimer" \
  -B6 -A18 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterContext.cpp
grep -n "Duplicated\|IsDuplicated\|isOlder" -B10 -A10 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NTCP2.cpp \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp
grep -n "AddRouterInfo\|GetProfile" -B4 -A12 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp
grep -rn "TunnelBuildThrottle\|is_throttled_build\|refresh_own_ri_if_due" -B4 -A12 src/
```

# Итерация 2026-12-12 (52): хранение netDb через трейт (WANTS.txt п.2)

## План

WANTS.txt п.2: пользователь библиотеки сам решает, где хранить пиров и
их профили — в памяти, файлом на пира, одной БД (sqlite) или во внешнем
API (S3). Значит, `NetDb` не должен держать `HashMap` у себя.

Заодно это нужно транспортам: проверка `SessionConfirmed` смотрит
timestamp сохранённого RI и профиль пира (`Duplicated`), а пул живёт в
своей задаче и не может брать `&NetDb`.

## Что сделано

- `src/netdb_storage.rs` (новый): трейт `NetDbStorage` (`Send + Sync`) —
  `get/snapshot/contains/len/put/insert/remove/clear/retain` для RI и
  `profile/has_profile/profile_count/update_profile/
  update_existing_profile/retain_profiles/remove_profile/
  mark_duplicated` для профилей. `get` возвращает `Arc<FullRouterInfo>`,
  поэтому читатель не держит блокировку хранилища;
- `MemoryStorage` — реализация по умолчанию, повторяет прежнюю мапу;
  `insert` атомарен под одной записью и следует `RouterInfo::IsNewer`
  (равный timestamp не заменяет);
- `NetDb` хранит `Arc<dyn NetDbStorage>`; `NetDb::with_storage` —
  конструктор для пользовательского хранилища, `NetDb::storage()` отдаёт
  тот же `Arc` транспортам;
- динамический флаг `RouterInfo::m_IsUnreachable` вынесен из
  `FullRouterInfo` в `NetDb` (`HashSet<IdentHash>` под `Mutex`): это
  runtime-состояние, в wire-формат не входит и внешнему хранилищу не
  место;
- методы, отдававшие ссылки на RI, теперь возвращают `Arc`
  (`get/iter/floodfills/closest_to/closest_floodfills/closest_routers`);
  `RouterContext::find_router` — тоже `Arc` (для своего RI — копия);
- `NetDbPeerSelector` держит свой RI в `Arc` и больше не `Copy`.

## Тесты

- `tests/netdb_storage.rs` (новый): `CountingStorage` доказывает, что
  RI, профили и `mark_duplicated` идут через подставленный трейт;
  `MemoryStorage::insert` держит правило `IsNewer`; `NetDb::new`
  работает на памяти;
- обновлены `tests/netdb.rs` (динамический флаг ставится через
  `NetDb::set_unreachable`, а не через RI) и `tests/router_context.rs`.

## Не сделано

- готовых реализаций «файл на пира»/sqlite/S3 нет: `netdb_store.rs`
  по-прежнему синхронизирует память с диском (`SaveUpdated`), это не
  `NetDbStorage`. Пользователь подставляет свою реализацию;
- `TransportPool` ещё не получает `Arc<dyn NetDbStorage>` — это шаг
  следующей итерации (`SessionConfirmed`/`Duplicated`).

## Грепы следующей итерации

```sh
grep -rn "NetDbStorage\|MemoryStorage\|with_storage\|netdb_storage" -B4 -A12 src/ tests/
grep -n "Duplicated\|IsDuplicated\|isOlder" -B10 -A10 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NTCP2.cpp \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp
grep -n "GetProfile\|AddRouterInfo\|FindRouter" -B4 -A14 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp
grep -rn "check_session_confirmed_router_info\|attach_netdb\|TransportPool" -B6 -A20 src/
```

# Итерация 2026-12-13 (53): `SessionConfirmed` — `Duplicated` и «старый RI»

## Что сделано

- `src/session_confirmed.rs` (новый) — общий разбор `SessionConfirmed` для
  NTCP2 и SSU2, зеркалит `NTCP2.cpp:1047-1119` и
  `SSU2Session.cpp:1353-1428`:
  - `confirm_ntcp2`/`confirm_ssu2` — чистые функции (время приходит
    параметром), порядок проверок как в i2pd: подпись и разбор RI →
    свежесть (90 мин) → «из будущего» (2 мин) → версия (`0.9.57` или
    high-bandwidth) → `AddRouterInfo` → `isOlder` + `Duplicated` → адрес
    семейства → published host → `s=`;
  - адрес и `s=` берутся у **сохранённого** RI (`ri1`), а не у
    присланного: так ловится подмена адреса старым RI;
  - `isOlder = received.ts + 2 мин < stored.ts`; если профиль уже
    `Duplicated` — отказ (`NTCP2.cpp:1085-1097`, `SSU2Session.cpp:1401-1413`);
  - host mismatch у старого RI помечает профиль `Duplicated`
    (`NTCP2.cpp:1105-1110`, `SSU2Session.cpp:1416-1422`);
  - `s=` чужого опубликованного адреса — `ban_address()`
    (`NTCP2.cpp:1114-1119`, `SSU2Session.cpp:1425-1429`);
  - IPv6 сравнивается по /64, Yggdrasil — по 7 байтам после первого;
    SSU2 для v6 тоже /64 (раньше сравнивался точный адрес — расхождение
    с i2pd устранено).
- Шов `SessionConfirmedNetDb` (объект-безопасный): вставка RI с
  возвратом «текущего» (`NetDb::AddRouterInfo`, включая `nullptr` при
  удалении), наличие профиля, флаг `Duplicated`, установка флага. `NetDb`
  реализует трейт, фаззер и тесты — свою реализацию.
- `TransportPool::attach_netdb` (по умолчанию пусто); `Router::attach`
  передаёт `RouterContext::netdb_handle()`. `Ntcp2Pool` и `Ssu2Pool`
  хранят `Arc<NetDb>` и вставляют RI из `SessionConfirmed` синхронно, до
  проверки адреса, как `netdb.AddRouterInfo` в i2pd.
- `check_session_confirmed_router_info` (оба пула) и
  `published_static_key_mismatch` остались публичными обёртками для
  тестов: без netDb проверка идёт по присланному RI.

## Тесты и фаззинг

- `tests/session_confirmed.rs` (новый): свежий RI вставляется в netDb;
  `Duplicated` у старее/новее; host mismatch старого RI помечает профиль,
  свежего — нет; `s=` published банится, unpublished — нет; SSU2 /64 для
  v6 и точное равенство для v4; проверка идёт по сохранённому RI;
  отказ netDb (обновление сделало RI недостижимым) завершает сессию.
- фаззер `SessionConfirmed` (новый): mock-netDb заполняется из входа,
  RI собирается из timestamp/host/`s=`/флагов; ожидание считается
  независимо из сырых полей и сравнивается с результатом. Первые
  прогоны нашли два дефекта **самого фаззера** (unspecified-host не
  является адресом семейства; вставка в netDb идёт и при отказе
  хранилища) — исправлено в цели, библиотека уже соответствовала i2pd.
  Повторный прогон: 40 820 исполнений, 2 405 новых путей, артефактов
  нет.

## Не сделано

- `RouterInfo::Update` (слияние с имеющимся RI при равном/старом
  timestamp) по-прежнему не реализовано: мы заменяем RI целиком, если он
  новее (`NetDb::add_router_info`);
- `RouterProfile::SetLastEndpoint` для неопубликованного адреса
  (`SSU2Session.cpp:1431-1435`) не реализован — в профиле нет
  `m_LastEndpoint` (см. `src/profiling.rs`).

## Грепы следующей итерации

```sh
grep -rn "confirm_ntcp2\|confirm_ssu2\|SessionConfirmedNetDb\|attach_netdb" -B6 -A20 src/
grep -n "SetLastEndpoint\|HasProfile\|GetProfile" -B4 -A12 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Profiling.cpp
grep -n "bool RouterInfo::Update\|RouterInfo::IsUnreachable" -B2 -A30 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterInfo.cpp
```

---

# Итерация 2026-12-13 (54): SSU2-хвост `SessionConfirmed` и бан за невалидный блок

## Что сделано

- `Ssu2Connection::recv_session_confirmed` обрабатывает остаток payload'а
  после блока `RouterInfo` так же, как i2pd `HandlePayload`
  (`SSU2Session.cpp:1455`): `extract_router_info` возвращает
  `(RouterInfo, offset)`, хвост уходит в
  `Ssu2DataSession::apply_blocks` (новый публичный метод в
  `src/ssu2_engine.rs`) с состоянием `SessionCreatedSent` — от него
  зависят `DateTime`/`Termination`/`Path Challenge`.
- `Ssu2DataSession::apply_blocks` прогоняет `ssu2_recv::handle_payload`
  и `apply_event` без разбора пакета/`ReceiveState` — шов для тестов и
  фаззинга (в бою i2pd шлёт в `SessionConfirmed` только RI + `Padding`,
  `:1172-1186`).
- `ConnReport::confirmed_extras: Option<RecvReport>` — отчёт по хвосту;
  `ConnParams::session_confirmed_extras` — шов инициатора для тестов
  (все четыре литерала `ConnParams` обновлены).
- `Ssu2Pool::apply_report`: хвост применяется
  (`apply_data_report(..., flush = false)`) **до** `QuickAck`/
  `Established` — как в i2pd. При `invalid_message` опубликованный адрес
  собеседника банится (`BanList`), сессия снимается, `Established()` не
  зовётся; при валидном хвосте — `QuickAck` + установка, как раньше.
  `accept_remote_router_info` теперь возвращает `(IdentHash, bool
  published)` — признак нужен для бана (`SSU2Session.cpp:1461-1463`).
- В `src/ssu2_recv.rs` добавлены недостающие проверки размеров:
  `FirstFragment` (`len < 9` или не влезает в I2NP-буфер →
  `invalid_message`) и `FollowOnFragment` (`len - 5 >
  SSU2_MAX_PACKET_SIZE` → `invalid_message`), как `:2224-2242`,
  `:2261-2291`. Раньше блоки просто уходили в sink.
- Записаны баги i2pd: `notes/i2pd-bugs.md` §35 (`handshakeState` без
  `SessionCreatedSent` — I2NP/фрагменты принимаются в
  `SessionConfirmed`), §36 (`m_IsInvalidMessage` в data-фазе не
  проверяется и не сбрасывается), §37 (`Done`+`Established` при
  `Termination` в хвосте). В `notes/ban-reasons.md` — новый §7 и строка
  в таблице покрытия.

## Тесты и фаззинг

- `tests/ssu2_conn.rs`:
  `invalid_block_after_router_info_rejects_session` (I2NP-блок 8 байт →
  `established == false`, `quick_ack_pending == false`, состояние
  `SessionCreatedSent`, `confirmed_extras.invalid_message == true`) и
  `valid_block_after_router_info_is_processed_and_session_establishes`
  (`DateTime` в хвосте обрабатывается, сессия устанавливается).
- `tests/ssu2_pool.rs`:
  `invalid_block_in_session_confirmed_bans_published_address` — «сырой»
  инициатор (`ConnParams` + `InitiatorHandshake` + настоящий UDP-сокет)
  шлёт `SessionConfirmed` с невалидным блоком; ответчик банит
  опубликованный loopback и не оставляет сессию в пуле.
- Новый фаззер `fuzz/fuzz_targets/Ssu2Accept.rs` (bin `Ssu2Accept`):
  оба конца — наши `Ssu2Connection` без сокетов/часов; вход задаёт
  `RouterInfo`, хвост, токен, мусор до рукопожатия и «рандом».
  Behavior assert'ы: мусор не устанавливает сессию; сессия не
  устанавливается по неполному `SessionConfirmed`;
  `established == !confirmed_extras.invalid_message`; независимое
  `oracle_invalid` по сырым байтам (те же проверки размеров, что в C++)
  запрещает установку и `QuickAck`; `NumericRange` — находка; RI и
  статический ключ установленной сессии совпадают с отправленными.
  Прогон 120 с: 26 653 исполнения, 2 377 новых путей, `peak_rss_mb:
  438`, артефактов нет.
- `Ssu2Session` (фаззер) получил op 14 — прямой `apply_blocks` на
  произвольном payload'е с тем же `oracle_invalid`; повторный прогон
  90 с: 37 422 исполнения, 2 503 новых пути, артефактов нет.
- `cargo fmt --check`, `cargo clippy --all-targets`,
  `cargo clippy --manifest-path fuzz/Cargo.toml --bin Ssu2Accept --bin
  Ssu2Session`, `cargo test --all-targets` — зелёные.

## Остаётся (перед реальной сетью)

- `RouterInfo::Update` (слияние с имеющимся RI при равном/старом
  timestamp) — по-прежнему заменяем RI целиком, если он новее
  (`NetDb::add_router_info`);
- `RouterProfile::SetLastEndpoint` для неопубликованного SSU2-адреса
  (`SSU2Session.cpp:1431-1435`) — в профиле нет `m_LastEndpoint`
  (`src/profiling.rs`).

## Грепы следующей итерации

```sh
grep -rn "session_confirmed_extras\|confirmed_extras\|apply_blocks" -B4 -A16 src/ tests/ fuzz/fuzz_targets/
grep -n "SetLastEndpoint\|m_LastEndpoint" -B6 -A18 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Profiling.cpp \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Profiling.h
grep -n "bool RouterInfo::Update" -A40 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/RouterInfo.cpp
grep -rn "fn add_router_info" -A40 src/netdb.rs src/netdb_storage.rs
```

---

# Итерация 2026-12-13 (55): `SetLastEndpoint`, подпись RI при приёме, подпись в `Update`

## Что сделано

- `RouterProfile::last_endpoint` (`m_LastEndpoint`): `set_last_endpoint`
  без `UpdateTime` (как i2pd), `last_endpoint`, `has_last_endpoint(v4)`
  (не unspecified, порт ≠ 0, семейство совпадает). `NetDb::set_last_endpoint`
  создаёт профиль при необходимости (`UpdateRouterProfile`).
- `SessionConfirmedNetDb::set_last_endpoint`; `confirm_ssu2` зовёт его
  после проверки `s=` и только для **неопубликованного** SSU2-адреса
  (`SSU2Session.cpp:1431-1435`). Опубликованный адрес профиль не трогает.
- Подпись `RouterInfo` теперь проверяется при приёме из сети:
  `RouterContext::handle_database_store` и `add_reseeded_router_info`
  (`RouterInfo.cpp:58-70` — конструктор с `ReadFromBuffer (true)`).
  Плохая подпись → `StoreHandling::Rejected`, прежняя запись не
  удаляется: i2pd `RouterInfo::Update` на плохой подписи возвращает
  `false` и оставляет RI как был. `NetDb::insert`/`add_router_info`
  подпись не проверяют — это сырое хранилище (диск/тесты), как
  `ReadFromBuffer (false)` при загрузке с диска.
- `FullRouterInfo::update` теперь заменяет и подпись, а не только body:
  раньше после `update_verified` в struct оставалась старая подпись —
  `to_buffer` давал невалидный RI. Тест
  `full_update_verified_replaces_full_body` проверяет подпись.
- Убраны устаревшие «не реализовано» из module-docs `router_info.rs`,
  `profiling.rs`, `netdb.rs`.

## Тесты и фаззинг

- `tests/profiling.rs`: `SetLastEndpoint` не меняет `UpdateTime`;
  `HasLastEndpoint` требует нужное семейство, непустой адрес и порт.
- `tests/session_confirmed.rs`: endpoint неопубликованного SSU2-пира
  попадает в профиль; для опубликованного — нет; при несовпадении `s=`
  endpoint не пишется.
- `tests/router_context.rs`: `DatabaseStore` с битой подписью
  отвергается и не попадает в netDb; при обновлении битый RI не
  затирает прежний.
- Фаззер `SessionConfirmed`: mock считает `SetLastEndpoint`; инвариант —
  вызов ровно один, только при успешной проверке и неопубликованном
  адресе. Прогон 90 с: 49 124 исполнения, 1 592 новых пути,
  `peak_rss_mb: 502`, артефактов нет.
- `cargo fmt --check`, `cargo clippy --all-targets`,
  `cargo clippy --manifest-path fuzz/Cargo.toml --bin SessionConfirmed`,
  `cargo test --all-targets` — зелёные.

## Не сделано

- `Ssu2Pool` пока **не использует** `last_endpoint` при исходящем
  подключении к неопубликованному адресу и не ведёт
  `m_ConnectedRecently` (`SSU2.cpp:225-248`, `:908-917`,
  `SSU2Session::Terminate` `:288`): i2pd подставляет последний endpoint,
  если он «недавно» (30 с / 160 с) был живым (hole punching).
- `RouterInfo::Update` как отдельный слой не нужен: `NetDb` заменяет
  запись целиком, профиль хранится отдельно по `IdentHash`. Разница
  остаётся в идентичности `Arc`: держатели старого `Arc<FullRouterInfo>`
  не увидят обновление (в i2pd `RouterInfo` мутируется на месте).
  Учесть, если появятся долгоживущие ссылки на RI.

## Грепы следующей итерации

```sh
grep -rn "last_endpoint\|set_last_endpoint\|has_last_endpoint" -B4 -A12 src/ tests/
grep -n "IsConnectedRecently\|AddConnectedRecently\|SSU2_MIN_HOLE_PUNCH\|SSU2_MAX_HOLE_PUNCH" -B6 -A16 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2.cpp \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2Session.cpp \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/SSU2.h
grep -rn "verify(&ri_bytes)\|verify(bytes)" src/router_context.rs
```

---

# Итерация 2026-12-13 (56): подписи streaming-пакетов

## Что сделано

- `IdentityEx::verify` теперь принимает и `RedDsaSha512Ed25519` (у i2pd
  это тот же верификатор, `typedef EDDSA25519Verifier RedDSA25519Verifier`,
  `Signature.h:583`); добавлен `identity::verify_signing_key(key_type,
  public_key, buf, signature)` — аналог `IdentityEx::CreateVerifier(keyType)`
  для transient-ключей offline-подписи.
- `streaming::process_options` — построчный перенос
  `Stream::ProcessOptions` (`Streaming.cpp:459-730`) без I/O и часов:
  - `DELAY_REQUESTED` (2 байта, 0 = immediate ack);
  - `FROM_INCLUDED`: известная identity не переразбирается;
    `full_len` берётся от неё, RSA отвергается, `verified = false`;
  - `MAX_PACKET_SIZE_INCLUDED` (2 байта);
  - `CLOSE`/`RESET` без ratchet-сессии — `verified = false`;
  - `OFFLINE_SIGNATURE`: `parse_offline_signature` повторяет
    `ProcessOfflineSignature` (`LeaseSet.h:202-222`), включая его
    `offset + N >= len` и «срок < now»; известный transient-ключ просто
    пропускается, неизвестный тип — ошибка;
  - `SIGNATURE_INCLUDED`: подпись проверяется по **всему** wire-пакету
    (`packet.to_bytes()`), у которого байты подписи обнулены; учитывается
    `packet->len`, а не конец options (особенность i2pd сохранена);
  - если пакет остался непроверенным — `Missing signature`.
- `Stream` хранит `remote_identity`, `transient`, `dont_sign`; каждый
  входящий пакет проходит `process_options` в
  `HandleNextPacket`-порядке: ACK всегда, options — на своём seqn и при
  доставке отложенных; ошибка → `Terminated` (как `Terminate ()` в i2pd).
- Исходящие SYN/SYNACK и CLOSE подписываются, data/ACK — нет. Первый SYN
  несёт 8 NACK'ов = `IdentHash` получателя; при `dont_sign` — 0 NACK'ов.
  Первый пакет (`m_LastReceivedSequenceNumber < 0`) получает
  `FLAG_NO_ACK`, `ackThrough = 0` (`htobuf32`), а не `0xFFFFFFFF`.
- Разметка исходящих пакетов повторяет `SendBuffer`/`SendQuickAck`/
  `SendClose`:
  - `resend_delay = m_RTO/1000` у SYN и data (усечение `uint8_t`,
    выход за диапазон — `NumericRange`), у CLOSE — 0
    (`Streaming.cpp:1109`, `:1470`);
  - SYN несёт первые байты из `m_SendBuffer` (до `m_MTU`), как
    `Streaming.cpp:1160-1215`;
  - follow-on data просит немедленный ACK (`DELAY_REQUESTED` + 2 байта
    нулевого интервала) не чаще `m_MinRTT/10` (`:1175-1195`);
  - plain ACK выставляет `DELAY_REQUESTED` после
    `REQUEST_IMMEDIATE_ACK_INTERVAL` (7500 мс) + случайный разброс до
    `..._VARIANCE` (3200 мс) от `m_LastSendTime`; у нас разброс
    детерминирован от `receiveStreamId` (`:1350-1375`). Choking-флагов
    нет — congestion control не реализован.
- `Stream::incoming` проверяет NACK-хеш получателя, создаёт поток и
  терминирует его при ошибке options; шов
  `has_lease_set: &dyn Fn(&IdentHash) -> bool` повторяет
  `FindLeaseSet` клиентского netDb и порядок
  `StreamingDestination::HandleNextPacket` (`Streaming.cpp:2310-2332`):
  без `LeaseSet` — `Err` и acceptor'а нет, с известным `LeaseSet` —
  acceptor получает **терминированный** поток, как i2pd
  (`notes/i2pd-bugs.md`, запись 38). `RouterContext` передаёт
  `remote_lease_sets.contains`.
- `StreamManager::handle_payload`/`RouterContext` принимают `now_s` —
  шов для срока offline-подписи; в проде `timestamp::now_s()`.
- Module-docs `stream.rs`/`streaming.rs` обновлены: что реализовано и
  чего нет (ratchets, congestion control, delayed ACK, offline-ключи на
  отправку).

## Тесты и фаззинг

- `tests/streaming.rs`: валидная подпись SYN; порча подписи; порча
  payload; `FROM` без подписи; CLOSE с подписью и без; offline-подпись
  transient-ключом; истёкший срок; подпись ключа не от destination'а.
- `tests/stream.rs`: первый SYN — `SIGNATURE_INCLUDED` + `FROM` +
  `NO_ACK`, `ackThrough = 0`, 8 NACK'ов с хешем получателя, `resend_delay
  = m_RTO/1000`; SYN с битой подписью без известного `LeaseSet` →
  ошибка и `accept() == None`; с известным `LeaseSet` — acceptor
  получает `Terminated`-поток; SYN с чужим NACK-хешем молча
  отбрасывается; SYN без подписи отвергается; follow-on data ставит
  `DELAY_REQUESTED` только вне `m_MinRTT/10`; CLOSE с `resend_delay =
  0`.
- Новый фаззер `fuzz/fuzz_targets/Streaming.rs` (state machine, без I/O):
  честный обмен двумя `StreamManager`, произвольные wire-байты,
  произвольные `StreamingPacket` в живой поток, запись/чтение/закрытие.
  Инварианты: SYN/CLOSE подписаны и проходят `process_options` с identity
  отправителя, изменение seqn ломает подпись, data/ACK не подписаны,
  первый SYN — 8 NACK'ов, без `LeaseSet` отправителя acceptor не
  вызывается, `resend_delay`/`DELAY_REQUESTED` как в i2pd, после
  RESET/TERMINATE поток заморожен и не шлёт пакетов, `NumericRange` —
  находка, `to_bytes(from_buffer(x))` воспроизводит вход.
  Прогон 90 с (после правок разметки и шва `has_lease_set`): 14 978
  исполнений, 660 новых путей, `peak_rss_mb: 463`, артефактов нет.
- `cargo fmt --check`, `cargo clippy --all-targets`,
  `cargo clippy --manifest-path fuzz/Cargo.toml --bin Streaming`,
  `cargo test --all-targets` — зелёные.

## Не сделано

- Отправка offline-подписей: `I2PPrivateKeys` умеет только Ed25519, нет
  `IsOfflineSignature`/`GetOfflineSignature`; входящие offline-подписи
  уже проверяются.
- Ratchet-сессии (`packet->from`): из-за них i2pd может не проверять
  подпись и выставляет `m_DontSign` для собеседника без подписи. У нас
  `dont_sign` всегда `false`, подпись обязательна.
- `PACKET_FLAG_DELAY_REQUESTED` в исходящих data-пакетах (i2pd шлёт
  `delay = 0` не чаще `m_MinRTT/10`) и `SIGNATURE_REQUESTED`.
- `Ping`/`Pong` (`ECHO`) и сжатие payload'а (`COMPRESSION_THRESHOLD_SIZE`).
- Живой прогон streaming против i2pd не снимался: для этого нужен
  destination с LeaseSet2 и туннелями; следующий шаг — на netns-стенде.
- Раскопанные баги/странности i2pd записаны в `notes/i2pd-bugs.md`,
  записи 38-44: acceptor получает терминированный поток; `>=` в
  `ProcessOfflineSignature`; лимит потоков превышается на один; счётчик
  входящих соединений тратится до проверки SYN; повтор с битой подписью
  не терминирует; FIN при неподтверждённых data; `m_LastACKRequestTime
  == 0` как sentinel.

## Грепы следующей итерации

```sh
grep -rn "process_options\|TransientVerifier\|OFFLINE_SIGNATURE" -B4 -A12 src/streaming.rs src/stream.rs
grep -n "PACKET_FLAG_DELAY_REQUESTED\|SIGNATURE_REQUESTED\|PACKET_FLAG_ECHO\|COMPRESSION_THRESHOLD" -B6 -A16 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Streaming.h
grep -n "IsOfflineSignature\|GetOfflineSignature\|Sign (" -B4 -A12 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Identity.h /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Identity.cpp
grep -rn "dont_sign\|FLAG_NO_ACK\|ack_through" -B6 -A12 src/stream.rs tests/stream.rs
```

# Итерация 2026-12-14 (57): общий модуль offline-подписи и `LeaseSet2` с `OFFLINE_KEYS`

## Что сделано

- Новый модуль `src/offline_signature.rs` — единая реализация
  `ProcessOfflineSignature` (`LeaseSet.h:204-220`) для всех объектов:
  `TransientVerifier` (тип ключа + публичный ключ), трейт
  `OfflineSignatureVerifier` (у `IdentityEx` — долговременный ключ, у
  `TransientVerifier` — blinded/transient), `parse_offline_signature`.
  Streaming-путь (`src/streaming.rs`) переведён на него; собственные
  копии типа и парсера удалены, поведение не менялось.
- `parse_offline_signature` принимает `now_s: Option<u64>`: `None` —
  срок не сверяется. Это нужно при повторном разборе уже принятого
  объекта: i2pd разбирает `LeaseSet2` один раз и держит объект, поэтому
  истечение offline-блока не делает ранее валидный LS2 невалидным.
- `LeaseSet2::from_buffer(buf, now_s)` теперь **принимает**
  `OFFLINE_KEYS`, как `LeaseSet2::ReadFromBuffer` (`LeaseSet.cpp:340-350`):
  блок `expires | key_type | pubkey | signature` разбирается и
  проверяется identity, хвостовая подпись — transient-ключом
  (`VerifySignature (m_TransientVerifier, ...)`, `:365-374`). Просроченный
  или битый блок — `Malformed` (`Offline signature failed`).
- `LeaseSet2::from_cached_buffer(buf)` — разбор уже принятого объекта:
  срок offline-блока не сверяется (см. выше). Используется в
  `build_destination_garlic`, где i2pd берёт готовый объект из кэша.
- `LeaseSet2` хранит сырой блок offline-подписи (`offline()`), поэтому
  `to_buffer()` воспроизводит wire-формат байт-в-байт, а `verify()`
  выбирает верификатор по наличию transient-ключа. Доступны
  `is_offline_signed()`, `transient()`, `offline()`.
- `Lsdb`: LS2 с `OFFLINE_KEYS` (type 3) сохраняется под ключом identity
  destination'а, просроченный блок отвергается.
- `Parse` API получил время: `LeaseSet2::from_buffer(..., now_s)`
  проброшен через `lsdb::ParsedLs::parse(bytes, store_type, now_ms)` и
  `router_context`.

## Тесты и фаззинг

- `tests/lease_set2.rs`: offline-подписанный LS2 разбирается,
  проверяется transient-ключом, round-trip байт-в-байт, `from_cached_buffer`
  игнорирует истёкший срок; просроченный блок — `Malformed`; подмена
  подписи авторизации — `Malformed`; подпись identity вместо transient
  не проходит; флаг `OFFLINE_KEYS` без блока — `Malformed` (как
  `if (!m_TransientVerifier) return;`).
- `tests/lsdb.rs`: LS2 c `OFFLINE_KEYS` сохраняется; просроченный блок
  не попадает в хранилище.
- `fuzz/fuzz_targets/LeaseSet2.rs`: время берётся из входа (флаг
  offline-подписи); assert'ы «флаг `OFFLINE_KEYS` ⇔ transient-ключ»,
  «подмена любого байта блока offline-подписи отвергается» (подпись
  авторизации покрывает `expires | key_type | pubkey`), round-trip и
  разбор из кэша. Прогон 90 с: 850 749 исполнений, 2543 новых пути,
  `peak_rss_mb: 501`, артефактов нет.
- `cargo fmt --check`, `cargo clippy --all-targets`, `cargo test
  --all-targets` — зелёные.

## Не сделано

- **Отправка** offline-подписей: у `I2PPrivateKeys` нет
  `IsOfflineSignature`/`GetOfflineSignature`, builder `LeaseSet2` не
  умеет подписывать transient-ключом (входящие уже проверяются).
- `EncryptedLeaseSet2` (type 5) в `Lsdb` по-прежнему отвергается:
  нужен внешний слой `ReadFromBufferEncrypted` (`LeaseSet.cpp:495-640`) —
  blinded-ключ из `b33`/destination, флаги, offline-подпись поверх
  blinded-верификатора, внешний ciphertext и подпись, без расшифровки
  (флудфиллу не нужен ключ destination'а).

## Грепы следующей итерации

```sh
grep -n "ReadFromBufferEncrypted\|m_BlindedPublicKey\|BlindPublicKey\|b33" -B6 -A20 \
  /home/u_uu/Documents/o/code/c/I2PD/libi2pd/LeaseSet.cpp
grep -n "EncryptedLeaseSet2\|MetaLeaseSet2" -B4 -A10 src/lsdb.rs src/database_store.rs src/lease_set2.rs
grep -n "Blind\|blinded" -B4 -A12 src/ed25519.rs src/identity.rs src/signature.rs
```

# Итерация 2026-12-14 (58): `EncryptedLeaseSet2` (тип 5) — внешний слой без расшифровки

## Статус

Сделано: `src/encrypted_lease_set2.rs`, приём типа 5 в `Lsdb`, фаззинг-цель
`EncryptedLeaseSet2`, тесты; попутно исправлены `Lsdb::is_newer_than`,
граница срока и найденный фаззингом баг Ed25519.

## Что сделано

- `LeaseSet2::ReadFromBufferEncrypted` (`LeaseSet.cpp:495-616`) разбирает
  два слоя. Флудфиллу destination-ключ неизвестен: конструктор с
  `key == nullptr` (`NetDb.cpp:403-431`) ограничивается внешним слоем и в
  `else`-ветке делает `SetBufferLen (offset + signature_len)`
  (`LeaseSet.cpp:610-615`). Повторили ровно это, Layer 2 не трогаем.
- Внешний слой: `blinded_sig_type(2) | blinded_pubkey(len по типу) |
  published(4) | expires(2) | flags(2) | [offline-блок] |
  lenOuterCiphertext(2) | ciphertext | signature`.
- Подпись покрывает `store_type(5) || тело до signature` (как у типа 3,
  `LeaseSet.cpp:383-395`); проверяется transient-ключом, если выставлен
  `OFFLINE_KEYS` (`:516-526`), иначе blinded-ключом. Offline-блок
  авторизует blinded-ключ, а не identity
  (`ProcessOfflineSignature (blindedVerifier, …)`).
- Заворот `(published + expires) * 1000LL` в `:514` — та же находка, что
  запись 48: у нас `NumericRange` с меткой
  `tags::ENCRYPTED_LEASESET2_PUBLISHED_PLUS_EXPIRES` (id 19).
- Флаги `UNPUBLISHED_LEASESET`/`PUBLISHED_ENCRYPTED` в этом слое i2pd не
  читает: `m_IsPublic` остаётся `true` (`LeaseSet.h:194`), поэтому тип 5
  хранится как публичный — mirror.
- `Lsdb`: тип 5 принимается, байты урезаются до `buffer_len` (i2pd отдаёт
  `GetBuffer ()/GetBufferLen ()`); тип 7 по-прежнему `Unsupported`
  («Store type 7 is not supported», `LeaseSet.cpp:359`).
- Правило обновления исправлено: `is_newer_than` смотрит на **входящий**
  store type, как `HandleDatabaseStoreMsg`; `AddLeaseSet2` заменяет
  запись при другом store type или большем `published`
  (`NetDb.cpp:410-411`), `AddLeaseSet` (тип 1) — только лежащий тип 1 и
  по сроку, иначе создаёт запись заново (`NetDb.cpp:363-398`).
- Граница срока приведена к i2pd: `IsExpired()` — это `ts >
  m_ExpirationTime` (`LeaseSet.cpp:246-251`), поэтому равенство ещё живое
  (`LsdbEntry::is_expired_at`); у типа 1 lease на разборе отбрасывается
  при `ts >= end_date + LEASE_ENDDATE_THRESHOLD` (`:165`), поэтому
  `storable` для него строгий.
- `router_context`: тип 5 проходит в `Lsdb`, `NotStorable` остаётся
  только у типа 7.

## Найдено фаззингом (баг в uu_i2p, не в i2pd)

`EncryptedLeaseSet2` принял объект с нулевыми blinded-ключом и подписью:
`ed25519-dalek::VerifyingKey::verify` допускает точки малого порядка, а
i2pd через `OpenSSL ED25519_verify` такой вход отвергает (проверено
отдельной C-программой). Перешли на `verify_strict`; регресс-тест
`tests/ed25519.rs::zero_public_key_and_zero_signature_are_rejected`,
минимизированный вход — в `fuzz/corpus/EncryptedLeaseSet2/`.

## Записи в `notes/i2pd-bugs.md`

50 (`EncryptedLeaseSet2`: длина ciphertext'а и флаги внешнего слоя),
51 (`AddLeaseSet` затирает LS2 типом 1), 52 (принимается любой
`Verifier`, а не только blindable).

## Тестируемый шов

`EncryptedLeaseSet2::from_buffer(bytes, now_s)` / `from_cached_buffer` /
`verify(bytes)` / `buffer_len()` — без сокетов, времени и глобального
состояния; `Lsdb::insert` того же типа; фаззинг-цель
`EncryptedLeaseSet2` (инварианты: урезание буфера идемпотентно,
`expiration_time_ms` согласован с полями, флаг/transient синхронны,
подмена подписанной части ломает проверку).

## Проверки

- `cargo fmt --check`, `cargo clippy --all-targets`,
  `cargo test --all-targets` — зелёные;
- фаззинг `EncryptedLeaseSet2` 120 с: 583 511 исполнений, 1350 новых
  путей, peak RSS 462 MB, артефактов нет (после фикса Ed25519
  минимизированные входы прогнаны по одному — не падают).

## Grep-выражения следующей итерации (клиентский слой, Layer 2)

```sh
grep -n "HandleDatabaseStoreMessage" -A120 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Destination.cpp
grep -n "requestedBlindedKey" -B8 -A12 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Destination.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Destination.h
grep -n "ReadFromBufferEncrypted" -A140 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/LeaseSet.cpp
grep -rn "requested_blinded\|handle_destination_database_store\|RemoteLeaseSet" -B4 -A10 src/lease_set_requests.rs src/router_context.rs
grep -rn "BlindedPublicKey\|blinded" -B3 -A8 src/*.rs | head -60
```

# Итерация 2026-12-14 (59): POC записи 49 — ключ `DatabaseStore` не связан с identity `LeaseSet2`

## Статус

Сделано: `examples/uu-i2p-poc-i2pd-netdb-key-mismatch.rs`, прогон на живом
флудфилле i2pd `3.0.0-295-gc483ec40`; запись 49 в `notes/i2pd-bugs.md`
обновлена (репро + исправлена формулировка про блокировку). Полная
цепочка с вариантами A–D и контраргументами — отдельный файл
`notes/i2pd-ls2-eviction-chain.md`.

## Зачем

На вопрос из #dev «как можно вытеснить чужой LS2, если его подпись не
пройдёт»: подпись ставится **своим** identity (i2pd проверяет её по
identity из тела, `LeaseSet.cpp:368-369`), а ключ netDb — отдельное поле
`DatabaseStore` (`NetDb.cpp:816`), которое `AddLeaseSet2` не сверяет с
`leaseSet->GetIdentHash ()`.

## Что показал POC (9 опытов, все на живом стенде)

1. LS2 poison (свой ключ A) под чужим store-ключом `K`: `LeaseSet2
   updated: <K>`, `DatabaseLookup K` отдаёт его байты.
2. Lookup по `A.ident` — not found: индекс только по store-ключу.
3. `victim` (ключи B, `published = now`) под `K`: poison с `published =
   now + 600` не заменяется — настоящий LS2 не публикуется (до ~12 мин,
   дальше «Expiration time is from future» не пускает, `LeaseSet.cpp:460-464`).
4. Контроль: `victim` под своим `B.ident` — сохраняется и отдаётся.
5. **Выбивание настоящего LS2**: под `B.ident` шлётся LS2, подписанный
   A, с `published = now + 600`, `expires = 60` и флагом
   `UNPUBLISHED_LEASESET`; `IsPublic ()` ложно → `m_LeaseSets.erase
   (ident)` (`NetDb.cpp:417-424`), lookup `B.ident` пуст. Заворот не
   нужен; жертва может перепубликовать, но атаку можно повторять.
6. **Цепочка 49+51**: настоящий LS2 жертвы под `C.ident`, затем LS1,
   подписанный A, под тем же `C.ident`. `AddLeaseSet` видит, что лежит
   не тип 1, и **безусловно** заменяет LS2 на LS1 (`NetDb.cpp:394`):
   `LeaseSet added: <C.ident>`, lookup отдаёт `DatabaseStore` типа 1
   (788 байт) с чужим identity. Это детерминированная замена, не гонка
   по `published`.
7. `published = 0xFFFF_FFFF`, `expires = 0xFFFF` (заворот, запись 48) под
   `K`: `Unpublished or expired or future` → `m_LeaseSets.erase (ident)`,
   lookup `K` пуст. Чужая запись стёрта без подписи её ключом.
8. **Тип 5 (`EncryptedLeaseSet2`) вытесняет чужой LS2**: под `D.ident`
   кладётся настоящий LS2 жертвы, затем туда же — валидный внешний слой
   типа 5 (140 байт), подписанный blinded-ключом A, с `published` на 10
   минут **меньше**. Смена store type входит в ветку без сравнения
   `published` (`NetDb.cpp:410-411`), `IsPublic () == true`, lookup
   отдаёт тип 5 вместо LS2. Живой прогон подтвердил, что `GetIdentHash
   ()` для типа 5 на флудфилле не нужен и не проверяется.
9. **Тип 5 стирает запись заворотом**: `published = 0xFFFF_FFFF`,
   `expires = 0xFFFF` во внешнем слое (`LeaseSet.cpp:514`) → UBSan
   `unsigned integer overflow`, `IsExpired ()` истинно → `erase`. Под
   `F.ident` лежал настоящий LS2 жертвы; после типа 5 lookup пуст.

Почему это веский повод чинить, а не «теоретический DoS»:

- ключ destination'а — публичный b32/ident; подпись жертвы не нужна,
  атакующий подписывает свой LS;
- одно сообщение `DatabaseStore` на флудфилл, без туннеля; повторяется
  автоматически, состояние атакующего не нужно;
- жертва не может ни опубликовать (блокировка по `published` до ~12
  мин), ни удержать запись (её LS2 стирается или заменяется снова);
  блокировка и выбивание комбинируются;
- страдают все, кто ещё не закэшировал LS2: lookup получает not found
  или чужой объект, новые соединения к destination'у невозможны; кэш
  клиента помогает только до истечения его lease;
- `AddLeaseSet` (тип 1) делает замену безусловной — это захват ключа,
  а не гонка;
- netDb-контракт «ключ = hash/store hash объекта» нарушается на самом
  сервере; клиенты вынуждены защищаться сами (`ident == key` в i2pd —
  защита клиента, а не флудфилла), а сторонний клиент, доверяющий
  ключу, получит чужой LS — для него это уже MITM.

Клиенты i2pd такой объект отвергают (`Destination.cpp:495`, `:449-450`),
поэтому это DoS разрешения адреса, а не MITM. Наш клиентский слой
(`router_context::handle_destination_database_store`) ведёт себя так же.

## Проверки

- `cargo build/clippy --example uu-i2p-poc-i2pd-netdb-key-mismatch` — чисто;
- `cargo fmt --check` — чисто;
- живой прогон 9 опытов на флудфилле `3.0.0-295-gc483ec40`, лог в
  `/tmp/opencode/poc-evict-t5.out`; тип 5 дополнительно дал UBSan-отчёт
  `LeaseSet.cpp:514:44` (запись 48).

## Grep-выражения следующей итерации (записи 50–52)

```sh
grep -n "MapLeaseSetKeys\|GetIdentHash () == \|GetIdentHash () !=" -B4 -A8 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/NetDb.cpp /home/u_uu/Documents/o/code/c/I2PD/libi2pd/Destination.cpp
grep -n "lenOuterCiphertext" -B4 -A12 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/LeaseSet.cpp
grep -n "CreateVerifier (blindedKeyType)" -B6 -A6 /home/u_uu/Documents/o/code/c/I2PD/libi2pd/LeaseSet.cpp
grep -rn "new_lease_set_typed\|EncryptedLeaseSet2\|store_lease_set" -B3 -A8 src/router_context.rs src/database_store.rs
```

# Живой прогон объединённого роутера против i2pd (SSU2 + NTCP2)

Первый прогон собранного роутера: `src/router.rs` (состояние +
транспорт + цикл событий), пример `examples/uu-i2p-router-i2pd.rs`.
До него «в сети» умели только POC'и, дёргавшие `Ssu2Pool` руками.
Позже к SSU2 добавилось NTCP2-плечо — раздел «Исходящая сессия по NTCP2».

## Как запускается

```bash
# тестовый i2pd (чистый netDb, reservedrange=false, httpproxy на 4445;
# в ssu2.conf также [ntcp2] enabled=true, port=12346, version=2 — для
# раздела про NTCP2 ниже)
~/.local/opt/i2pd-uu/run-ssu2.sh

RUST_LOG=uu_i2p=debug cargo run --example uu-i2p-router-i2pd -- \
    ~/.local/opt/i2pd-uu/datadir/router.info 127.0.0.1:12345 --secs 40
```

Пример делает ровно то, что делал бы роутер:

1. слушает UDP на `127.0.0.1:0`, собирает `RouterContext` с RI, где
   опубликован loopback и caps `f` (`RouterConfigBuilder::allow_reserved_advertise(true)`
   — аналог i2pd `reservedrange = false`);
2. `Router::dial` — исходящая SSU2-сессия;
3. `Router::send` — свой RI (`DatabaseStore`) и `DatabaseLookup` за RI
   собеседника;
4. `curl`-запрос через HTTP-прокси i2pd случайным `.b32.i2p`: i2pd идёт за
   `LeaseSet` к ближайшему флудфиллу — к нам;
5. `Router::run_until` крутит тик (запросы netDb, публикация RI,
   обслуживание транспорта).

## Что подтвердилось

Со стороны i2pd (`/tmp/opencode/i2pd-ssu2.log`):

```
SSU2: Session with 127.0.0.1:42453 (OlZ2) established
NetDb: RouterInfo added: OlZ2jzw0uxH2OKynsSkmdAVtMfg02g28PRKuFWFMqf4=   # наш RI из SessionConfirmed
NetDb: Got request with type 1
NetDb: Store request: RouterInfo OlZ2...                                  # наш DatabaseStore
NetDbReq: DatabaseSearchReply for QwU4xbkE137XtG7rrtFanvSlq36DVUQFab-...  # ответ на его LeaseSet-lookup
Router: Publishing our RouterInfo to OlZ2. reply token=3424883486        # его garlic нам
```

Из вывода примера:

```
demo: соединение установлено transport=SSU2
router: RouterInfo добавлен в netDb transport=SSU2        # ответ на наш DatabaseLookup
demo: принято I2NP msg_type="Garlic" len=220             # его RI роутерным garlic
router: DatabaseLookup ... lookup_type=LeaseSet           # его lookup к нам как флудфиллу
=== Итог ===
Пир в карте сессий: Some(Ssu2)
I2NP принято: DatabaseLookup=9 DatabaseStore=1 прочих=19 | RI в netDb=1 | необработано=17
```

То есть полный цикл: сессия → публикация RI → lookup туда и обратно →
`DatabaseLookup` от i2pd → наш `DatabaseSearchReply`. Прокси, разумеется,
отдаёт `500` (LeaseSet'а не существует), но это и есть ожидаемое поведение
флудфилла без LS.

## Входящая сессия (`--accept`)

Отдельный прогон (`--accept`, 60 с) проверяет **входящий** путь: после
размена пример рвёт свою сессию (`Router::close` → пул шлёт `Termination`)
и ждёт, чтобы i2pd позвонил сам. i2pd это и делает, когда ему есть что
отправить: `Transports::PostMessages` → `ConnectToPeer` (адрес — из нашего
RI в его netDb, куда тот попал из `SessionConfirmed`).

```
--- Рвём свою сессию (её события разберёт цикл ниже) ---
Свою сессию закрыли (true); дальше ждём входящую: i2pd должен позвонить сам
Триггер: GET http://<b32>.b32.i2p/ через прокси i2pd
demo: соединение установлено ... nth=1        # наша исходящая (события копятся до старта цикла)
demo: соединение установлено ... nth=2        # ← входящая: её начал i2pd
=== Итог ===
Пир в карте сессий: Some(Ssu2)
Сессий установлено: 2
I2NP принято: DatabaseLookup=18 DatabaseStore=0 прочих=13 | RI в netDb=1 | необработано=9
```

Со стороны i2pd:

```
SSU2: Session with 127.0.0.1:51240 (NsDL) terminated      # наша Termination
SSU2: Connecting to 127.0.0.1:51240 (NsDL)                # ← он звонит сам
SSU2: Session with 127.0.0.1:51240 (NsDL) established
NetDb: DatabaseLookup for ... received                    # его lookup'ы к нам как флудфиллу
```

То есть пул сам поднимает сессию в роли ответчика, а `Router` получает
обычные `Established`/`Message` и отвечает на них теми же путями, что и в
исходящей сессии: разницы нет — «направление» живёт только в пуле.

Заодно видно, как i2pd ведёт себя с нашими *старыми* RI: он продолжает
звонить на порты прошлых прогонов (`R0We`, `OlZ2`, `WLUn`, `aqCK`) и
ругается `Session ... was not established after 5 seconds`. Это не наш
баг, а цена того, что i2pd не чистит netDb: перед серией прогонов лучше
перезапустить тестовый i2pd (`run-ssu2.sh` чистит `datadir/netDb`).

## Исходящая сессия по NTCP2 (`--ntcp2`)

Тот же роутер, но соединение — TCP: `Ntcp2Transport` (обёртка над
`Ntcp2Pool`) с владеющим `Ntcp2Local` (ключи/IV/`netId` из `RouterConfig`,
свой RI — из `RouterContext`).

```bash
RUST_LOG=uu_i2p=debug cargo run --example uu-i2p-router-i2pd -- \
    ~/.local/opt/i2pd-uu/datadir/router.info 127.0.0.1:12345 --ntcp2 --secs 40
```

Наш вывод:

```
ntcp2 pool: сессия установлена (Alice) peer=dM7B... addr=127.0.0.1:12346
demo: dial transport=NTCP2
demo: соединение установлено transport=NTCP2 nth=1
demo: RouterInfo добавлен в netDb          # его RI пришёл блоком RouterInfo
=== Итог ===
Пир в карте сессий: Some(Ntcp2)
```

i2pd (`/tmp/opencode/i2pd-ssu2.log`):

```
NTCP2: Connected from 127.0.0.1:38988
NTCP2: SessionRequest received 64
NTCP2: SessionCreated sent
NTCP2: SessionConfirmed received
NTCP2: SessionConfirmed from 127.0.0.1:38988 (MXXA)
NetDb: RouterInfo added: MXXANd51Ca7-~Ra9T4kt5kh4hreA08bF6MEb91-qBoY=
Router: Publishing our RouterInfo to MXXA. reply token=2856562295
NTCP2: Sent length 764 | 983               # его garlic и DatabaseStore
```

Handshake (Noise XK) прошёл целиком, наш RI ушёл в `SessionConfirmed` и
i2pd его принял, дальше I2NP идёт по NTCP2 в обе стороны: он шлёт нам
garlic (`DatabaseLookup` за RI и `LeaseSet`, `DatabaseStore`), мы
отвечаем. Сессия прожила весь прогон (40 с) без переподключений.

Чего потребовал именно NTCP2:

- **NTCP2-адрес в своём RI.** i2pd в `EstablishSessionAfterSessionConfirmed`
  (`NTCP2.cpp:1053`) берёт `GetNTCP2V4Address()` из нашего RI и сверяет
  его `s` со статическим ключом handshake; нет адреса — «Address not
  found in SessionConfirmed» + термин, не тот `s` — «Wrong static key»,
  host не совпал с источником — `eNTCP2Banned`. Поэтому пример
  публикует `listen_published(ntcp2_addr, 127.0.0.1)`.
- **Свежий RI.** i2pd рвёт сессию на RI старше 90 минут и на RI «из
  будущего» (2 минуты). Наш timestamp — `now_ms()`, ок.

Закрытие: `Router::close` на NTCP2-сессии — это
`Termination(NormalClose)`, и i2pd его разбирает:

```
NTCP2: Received length 28
NTCP2: Termination. reason=0
NTCP2: Session with 127.0.0.1:33176 (hu3m) terminated
```

### Входящая сессия по NTCP2 (`--ntcp2 --accept`)

Пул NTCP2 теперь и принимает: `Ntcp2Pool::listen` (accept-loop, зеркало
`NTCP2Server::HandleAccept` — проверка `IsInReservedRange`, одна
«ожидающая» сессия на IP, таймаут `NTCP2_ESTABLISH_TIMEOUT`), сессия
живёт в своей задаче, а общий таймер (`run_maintenance`) следит за idle
(`NTCP2_TERMINATION_TIMEOUT` ± разброс) и раз в
`NTCP2_ROUTERINFO_RESEND_INTERVAL` повторяет наш RI
(`SendLocalRouterInfo(update = true)`).

```bash
RUST_LOG=uu_i2p=debug cargo run --example uu-i2p-router-i2pd -- \
    ~/.local/opt/i2pd-uu/datadir/router.info 127.0.0.1:12345 --ntcp2 --accept --secs 30
```

После нашего `Termination` i2pd звонит сам; транспорт выбирается
случайно (`Transports::SetPriority`, SSU2/NTCP2 — 1/2), так что
входящий NTCP2 ловится со второго-третьего прогона. Когда монетка
выпала на NTCP2, у нас:

```
ntcp2 pool: входящая сессия установлена (Bob) peer=127.0.0.1:53919
demo: соединение установлено transport=NTCP2 nth=2
```

а у i2pd:

```
NTCP2: Connecting to 127.0.0.1:37363 (ZmcK)
NTCP2: Connected to 127.0.0.1:37363 (ZmcK)
NTCP2: SessionCreated received 64           # наш SessionCreated (мы Bob)
NTCP2: SessionConfirmed sent
NTCP2: Received length 826
NTCP2: Block type 2 of size 800
NTCP2: RouterInfo flag=0                    # наш RI, отправленный пулом после установки
```

То есть входящий путь NTCP2 (accept-loop → Noise XK в роли Bob →
`SendLocalRouterInfo`) отработал против настоящего i2pd; раньше i2pd в
этом же месте получал «No activity for 50 seconds» и рвал сессию.

## Почему i2pd ругался на окно отправки (и что сделано)

В первых прогонах сразу после нашего закрытия сессии i2pd писал:

```
SSU2: Outgoing messages queue to NsDL is semi-full (size = 1, lag = 1499, rtt = 2)
SSU2: Packet was not Acked after 6 attempts. Terminate session
```

Это `SSU2Session::PostI2NPMessages` (`SSU2Session.cpp:407`): в очереди на
отправку висят I2NP-сообщения, а `SendQueue` их не отправляет, потому что
окно заполнено (`m_SentPackets.size () > m_WindowSize`) — i2pd считает
неподтверждёнными пакеты, которые он успел нам послать **до** того, как
узнал о нашем `Termination`.

Причина была на нашей стороне: `close_session` слал `Termination` и тут же
убирал сессию, поэтому весь «хвост» пакетов i2pd оставался без `Ack`. i2pd
же в `Closing` живёт ещё до одного тика терминации
(`SSU2Server::HandleTerminationTimer`, `SSU2.cpp:1109`;
`SSU2_TERMINATION_CHECK_TIMEOUT` = 23 с + разброс до 5 с, `SSU2.h:29-30`) и
продолжает писать в сессию.

Теперь закрытие «доигрывается» (см. `Session::drain_until` в
`src/ssu2_pool.rs`): сессия сразу исчезает из карт и наружу уходит
`Disconnected`, но по `conn_id` она ещё
`SSU2_TERMINATION_CHECK_TIMEOUT` принимает и **подтверждает** пакеты
собеседника (содержимое игнорируется). Прогон с `--accept` после правки:

```
[23:30:41] SSU2: Session with 127.0.0.1:54637 (CnAr) established
[23:30:46] ...  мы закрыли сессию (Termination)
[23:31:02] SSU2: Session with 127.0.0.1:54637 (CnAr) terminated   # тик терминации i2pd
[23:31:02] SSU2: Session with 127.0.0.1:54637 (CnAr) established  # и он сразу звонит сам
```

Ни одного `semi-full` (в прошлом прогоне их было 5 за 8 секунд) и ни одного
`not Acked after 6 attempts` для нашей сессии: i2pd спокойно доходит до
своего тика терминации, а не выбивает сессию исчерпанием повторов.
Последний `not Acked` в логе — уже после выхода примера (сессия к `CnAr`
осталась без нас), это ожидаемо.

Замечание: сами `semi-full` в `Closing` возможны и у i2pd с i2pd — в
`Closing` `IsEstablished ()` ложно, поэтому `SendQueue` не отправляет уже
поставленные в очередь сообщения; ругань идёт от верхнего слоя, который
продолжает их ставить. Наш `Ack` убирает только часть с неподтверждёнными
пакетами (и вместе с ней — выбивание сессии по `Resend`).

## Что пришлось доделать по ходу

1. **Роутерный garlic (`Noise_N`)** —
   `RouterContext::handle_router_garlic`. i2pd *каждое* роутерное
   сообщение (DatabaseLookup флудфиллу, публикация RI, публикация LS)
   шлёт как `WrapECIESX25519MessageForRouter`:
   `aepk(32) || AEAD(blocks)` на статический ключ получателя, без тега и
   без состояния (`Garlic.cpp:752`, `ECIESX25519AEADRatchetSession.cpp:1520`).
   Наш `handle_garlic` умел только destination-сессии (теги/NS), поэтому
   первый же garlic от i2pd падал в `aead: decrypt failed`. Теперь
   `Router::handle_garlic` пробует оба пути (как i2pd
   `PostGarlicMessage`), а I2NP из Local-clove'ов гоняет через **свой**
   диспетчер — иначе ответ на `DatabaseLookup` некуда отправить.
2. **Ошибка одного сообщения не должна ронять цикл.** В первом прогоне
   `run_until` вернул `Err` на кривом garlic, пример упал, сессия
   оборвалась (`SSU2: Packet was not Acked after 6 attempts`). Теперь
   `run_until` логирует ошибку события и продолжает — как i2pd, где
   исключение в `HandleI2NPMessage` не валит процесс.
3. **Флаг `allow_reserved_advertise`** в `RouterConfigBuilder` — чтобы
   вообще можно было собрать RI с loopback: i2pd рвёт `SessionConfirmed`
   на `Host mismatch` (`SSU2Session.cpp:1400`), не будь loopback
   разрешён в RI.
4. **«Доигрывание» закрытой сессии** — `Session::drain_until`: см.
   выше, «Почему i2pd ругался на окно отправки».
5. **Исходящий NTCP2** — `Ntcp2Local`/`Ntcp2Transport`, события
   `Established`/`Disconnected` и `Termination` при закрытии:
   см. выше, «Исходящая сессия по NTCP2».
6. **Входящий NTCP2 (accept-loop)** — `Ntcp2Pool::listen`, владение
   `Ntcp2Local`/`local_ri` в пуле, задача таймеров (idle + повтор RI) и
   `Ntcp2SessionWrite::send_router_info`: см. выше, «Входящая сессия по
   NTCP2».

## Флудфилл: что видно живьём

Режим флудфилла — `lsdb` для `LeaseSet`'ов, ответы на
`DatabaseLookup`, `DeliveryStatus` на `DatabaseStore` с `reply_token`,
флуд вперёд. Ниже — что из этого удалось увидеть в прогоне против
одиночного i2pd, а что эта среда проверить не даёт.

**Стенд обновлён до i2pd 3.0.0-5-g9725b8b2 (0.9.71).** Это сняло оба
старых блокера: i2pd теперь строит 0-hop туннели и его собственный
`Tunnels: Test of ... successful`, поэтому destination публикует
**свежий** `LeaseSet2`, а туннельный слой принимает наши
`TunnelGateway`.

**Что подтвердилось живьём.**

- i2pd (не флудфилл, `notransit = true`) публикует нам свой
  `LeaseSet`: в лог приходит роутерный garlic с `DatabaseStore`
  `store_type = LeaseSet2`, мы его разбираем и валидируем
  (`lsdb::insert`) — `published_ms = 1792538592000`,
  `expires_ms = 1792538757000` (165 с), подпись сходится. Через 28 с
  приходит обновление с новым `published_ms`, `lsdb` его принимает
  (`router: LeaseSet обновлён`).
- Ответ на `DatabaseLookup` за этим LS уходит **через туннель**:
  `tunnel_id = 3247434602`, внутри `TunnelGateway` — `DatabaseStore`
  (673 байта). В i2pd это видно как
  `Tunnel: Gateway of 673 bytes for tunnel 3247434602, msg type 11`,
  затем `Destination: Remote LeaseSet`, `Own remote LeaseSet dropped`,
  `Published LeaseSet verified`. То есть lookup-ветка `build_lookup_reply`
  проверена на настоящем i2pd.
- `DeliveryStatus` (43 байта: `TunnelGateway` с вложенным `DeliveryStatus`,
  `msg type 10`) i2pd принимает, и публикация подтверждается:
  `Destination: Publishing LeaseSet confirmed`. Наш `reply_token`
  доходит до адресата.
- i2pd шлёт нам `SSU2: PeerTest msg=1 sent to ZLEa` — начало
  PeerTest-сценария (msg 1–4 внутри сессии). У нас блок пока только
  логируется (`block not handled`) — это следующий этап.

### Подтверждение публикации своего RouterInfo

До 2026-10-27 наша публикация уходила с `reply_token = 0`: i2pd молча
принимал `DatabaseStore`, а роутер не знал, дошло ли. Теперь
`RouterPolicy::ri_publish_targets` умеет исключать уже опрошенные
флудфиллы, `publish_own_ri_at` просит `DeliveryStatus` (gateway — мы,
`tunnel_id = 0`), а `handle_delivery_status` сверяет `msg_id` с
`publish_reply_token` (i2pd `PostDeliveryStatusMessage`).

Проверено на лабораторном i2pd (`3.0.0-41-gbbfd3485`), которому в
`ssu2.conf` временно добавили `floodfill = true` — иначе в netDb не
было ни одного флудфилла и публиковать было некому:

```
router: свой RouterInfo опубликован, ждём DeliveryStatus peer=sJ~… token=957748755
router: принято I2NP msg_type="DeliveryStatus" len=12
router: публикация своего RouterInfo подтверждена peer=sJ~… token=957748755
```

На стороне i2pd в том же прогоне видно и обратное направление — он
публиковал свой RI нам как флудфиллу и получил наш `DeliveryStatus`:

```
Router: Publishing our RouterInfo to 3aO7. reply token=3252778912
Router: Publishing confirmed. reply token=3252778912
```

Не подтвердившаяся публикация (нет `DeliveryStatus` 1600 мс) уходит
следующему флудфиллу; после 15 адресатов список исключённых
сбрасывается — как `ROUTER_INFO_CONFIRMATION_TIMEOUT` и
`ROUTER_INFO_MAX_PUBLISH_EXCLUDED_FLOODFILLS` в `RouterContext.h`.

**Как это выглядело до 3.0.0 (баг 11, историческое).**

На 2.61.0-822 i2pd публиковал один и тот же **истёкший** `LeaseSet2`
(retry каждые ~11–33 с), а входящие gateway-сообщения через SSU2
принимались на уровне SSU2 (`Block type 3 of size 43` + `SSU2: I2NP
message`), но до туннельного слоя не доходили: ни `Tunnel: Gateway of`,
ни `Tunnel not found`. Собственный тест 0-hop inbound-туннеля i2pd тоже
падал (`Tunnels: Test of tunnel <id> failed`). Гипотеза — потерянный
wakeup в `Tunnels::Run` (`libi2pd/Tunnel.cpp:602`) при
`Queue::Wait` (`libi2pd/Queue.h:75`) без проверки `IsEmpty ()` и
молчаливый дроп просроченных элементов (`Tunnel.cpp:612`); записана как
баг 11. В 3.0.0 путь работает, отдельного репро бага так и нет.

**Что ещё не проверяется в одиночном стенде.**

- Зашифрованный ответ на lookup (`reply key` + тег →
  `WrapECIESX25519Message`): ответ идёт в туннель, и i2pd его разбирает,
  но был ли в запросе `reply key`, из логов не видно — шифрование
  по-прежнему не отличить от plaintext по внешнему поведению.
- Флуд вперёд: нужен хотя бы один второй флудфилл в netDb (в стенде их
  ноль).
- Суточная выборка флудфиллов (`andNextDay`) — `TODO(floodfill)` в
  `router_context.rs`.

## PeerTest: ответ Боба «нет Charlie»

i2pd периодически (раз в ~30–40 с) шлёт нам `PeerTest msg=1`: он выбрал
нас Бобом и просит проверить его адрес. В стенде всего один собеседник,
второго роутера (Charlie) взять негде, поэтому мы отвечаем `msg=4` с
кодом `BobNoCharlieAvailable` (2) — ровно как i2pd в ветке
`Charlie not found` (`SSU2Session.cpp:2601`), с нулевым хешем и эхом
подписанных данных Алисы.

Разбор формата и остатка работы — в `notes/ssu2-peer-test.md`.

Наша сторона:

```
handle_peer_test_msg1: no Charlie; sending msg 4 error ident=dM7B... nonce=3928607363
send_peer_test: PeerTest sent msg=4 code=2
```

i2pd (`/tmp/opencode/i2pd-ssu2.log`):

```
SSU2: PeerTest msg=1 sent to MmjO
SSU2: PeerTest msg=4 code=2
SSU2: Peer test 4 error code 2 from MmjO
```

То есть блок разобран и ответ до него дошёл. Чего ещё нет:
`msg 2/3` (Боб при живом Charlie), `msg 4` с `Accept` на стороне Alice,
out-of-session `msg 5/6/7` (`SSU2PeerTestSession`, intro-key-крипта) и
Relay/Introduce — для них нужен второй роутер.

## Что в логе шумит и почему

- `ShortTunnelBuild` (17 «необработано») — i2pd строит туннели и выбрал
  нас хопом: слой туннелей — шаг 3b, поэтому просто логируем.
- `router: флудфиллов нет — свой RouterInfo не публикуем`: в netDb
  только i2pd, а он не флудфилл (`notransit = true`). Публикация в тик
  включится, когда в netDb появится настоящий флудфилл.
- `handle_peer_test: message not implemented yet` (msg 2/3/4) —
  PeerTest за пределами ветки «нет Charlie»; этап 3, пока фиксируем.

## Exploratory-lookup и ответ `DatabaseSearchReply` (2026-10-27)

Проверка порта `NetDb::GetExploratoryNonFloodfill` (`NetDb.cpp:1362`,
итерация 3) на живом i2pd. Стенд — лабораторный i2pd
`3.0.0-41-gbbfd3485` под ASan (`/tmp/opencode/i2pd-lab`), поднятый
флудфиллом, чтобы он сам шёл к нам с exploratory-запросами:

```sh
# floodfill = true в ssu2.conf, пустой netDb/peerProfiles
/tmp/opencode/i2pd-lab/... i2pd --conf .../ssu2.conf --datadir .../datadir ...

rm -f /tmp/opencode/expl-live.log
UU_I2P_LIVE_RI=/tmp/opencode/i2pd-lab/datadir/router.info \
UU_I2P_LIVE_SSU2=127.0.0.1:13345 UU_I2P_SECS=125 RUST_LOG=uu_i2p=debug \
    target/debug/examples/uu-i2p-router-i2pd > /tmp/opencode/expl-live.log 2>&1
```

Прогона на 40 с **не хватает**: `ScheduleExploratory` ставит первый тик на
`EXPLORATORY_REQUEST_INTERVAL` (55 с, `NetDbRequests.h:32`), затем интервал
`(55 + rand%55)/2` при `numRouters < 2500`. Нужно ~120 с.

i2pd (`i2pd.log`):

```text
NetDbReq: Exploring new 9 routers ...
NetDbReq: DatabaseSearchReply for rEW8kQPmmXkGaXc0WdxWPCft5XoyREuwVzXYGSywxL8= num=0
... (по строке на каждый из 9 запросов, затем повтор на следующем тике)
```

Обе стороны сошлись на 9 запросах в тик, наш роутер их разобрал и ответил
(`expl-live.log`):

```text
router: принято I2NP transport=SSU2 peer=sJ~chki... msg_type="DatabaseLookup" len=99
router: DatabaseLookup peer=sJ~chki... key=vrc3zei... lookup_type=RouterInfo
router: ответ на DatabaseLookup peer=sJ~chki... key=vrc3zei... tunnel_id=0
```

`num=0` в ответе — правильное поведение для этого стенда: в netDb нашего
роутера только сам i2pd (`RI в netDb=1`), а он флудфилл, поэтому
exploratory-выборка не-флудфиллов пуста. Непустой ответ живьём не увидеть
без netDb с не-флудфиллами; он покрыт тестами `tests/netdb.rs` (выборка) и
`tests/router_context.rs::lookup_exploratory_returns_non_floodfills` (тело
`DatabaseSearchReply`).

Побочная находка: **i2pd шлёт такие запросы с флагом
`ROUTERINFO_LOOKUP` (0x08), а не `EXPLORATORY_LOOKUP` (0x0C)** — у прямого
`CreateRequestMessage(const IdentHash&)` в `NetDbRequests.cpp:56` потерян
`m_IsExploratory`. Отсюда `lookup_type=RouterInfo` в нашем логе, ответ по
ветке «ближайшие флудфиллы» вместо exploratory и повтор запроса до
`MAX_NUM_REQUEST_ATTEMPTS`. Разбор — `notes/i2pd-bugs.md`, пункт 14.

## Исходящие exploratory-запросы (2026-10-27)

Проверка порта `NetDbRequests::Explore` (`NetDbRequests.cpp:478`) на живом
i2pd-флудфилле (`/tmp/opencode/i2pd-lab`, в конфиге на время прогона
`notransit = false` + `floodfill = true`, netDb и peerProfiles пустые).

```sh
UU_I2P_LIVE_RI=/tmp/opencode/i2pd-lab/datadir/router.info \
UU_I2P_LIVE_SSU2=127.0.0.1:13345 UU_I2P_SECS=80 RUST_LOG=uu_i2p=debug \
    target/debug/examples/uu-i2p-router-i2pd > /tmp/opencode/expl-out.log 2>&1
```

Наш роутер (netDb = только сам флудфилл, `num_routers=1`):

```text
17:30:19 INFO  router: exploratory-запросы новых роутеров count=9 num_routers=1
17:30:19 DEBUG router: DatabaseSearchReply peer=sJ~chki... peers=0
```

i2pd принял ровно 9 запросов **с правильным флагом** и ответил по
exploratory-ветке (`GetExploratoryNonFloodfill`, `NetDb.cpp:1008`):

```text
NetDb: DatabaseLookup for glYzfPwGKcmPi8SIzoBJ~93DYYiyyS6apSByEag~A2M= received flags=12
...
NetDb: Exploratory close to glYzfPwGKcmPi8SIzoBJ~93DYYiyyS6apSByEag~A2M= 0 excluded
```

`flags=12` (0x0C) — здесь i2pd ведёт себя зеркально своему же багу 14: его
собственные прямые exploratory-lookup'ы уходят с 0x08, а наши — с 0x0C.
`0 excluded` и пустой `DatabaseSearchReply` — верно: в netDb флудфилла нет
ни одного не-флудфилла.

Непустой список живьём не проверить без второго роутера в netDb стенда —
эта ветка покрыта `tests/netdb.rs` (выборка) и
`tests/router_context.rs::lookup_exploratory_returns_non_floodfills`
(тело `DatabaseSearchReply`).

## Стенд переведён на `3.0.0-244-ga75bfb78` (2026-12-07)

`~/.local/opt/i2pd-uu/run-ssu2.sh` теперь запускает
`i2pd_asan_ubsan_3.0.0-244-ga75bfb78` (раньше — `3.0.0-92-gb8936035`).
Остановка старого процесса — только `kill -9 <pid>` (после `killall`
asan-бинарник зависает и не реагирует).

Прогон `tests/live_i2pd_ssu2.rs` против нового стенда (2026-12-07,
23:22 UTC): TokenRequest/Retry → SessionRequest → SessionCreated →
SessionConfirmed → Established → `RouterInfo` в обе стороны, наш
`Termination` с `reason=0`, i2pd пишет `established` и затем
`terminated`. В логе стенда по нашей сессии ни одного warning/error.

Что видно в asan+ubsan при старте (не наша вина):

- `libi2pd/SSU2.cpp:176` — `mtu` усекается в `uint16_t`
  (`runtime error: ... value 65536 ... changed the value to 0`), потому
  что MTU loopback в Linux равен 65536; это `notes/i2pd-bugs.md`, п. 27;
- шум из `libstdc++` (`ext/atomicity.h:120`, `__exchange_and_add_single`)
  — `shared_ptr`-reference-count в `LogPrint`, артефакт gcc 16 + UBSan,
  к i2pd-коду не относится (мы уже глушили такой же в `libi2pd/Base.cpp`).

## Повторный перевод на `3.0.0-245-gc536494c` (2026-12-07, 23:58 UTC)

Пришёл ответ на наш отчёт про MTU, заодно апстрим сделал
`c536494c` (atomic `m_Profile`). `run-ssu2.sh` переключён на
`i2pd_asan_ubsan_3.0.0-245-gc536494c`, старый процесс снят `kill -9`,
datadir почищен скриптом. Стенд поднялся, SSU2 слушает `127.0.0.1:12345`,
HTTP-прокси `:4445`.

Новое UBSan-сообщение в этом бинарнике (тоже не наша вина):
`libstdc++` `chrono:1780` — `unsigned integer overflow: 1470026 +
4293499296` внутри `std::chrono::year_month_day::_S_from_days` при печати
времени в лог (`--logclftime`, `std::format`). Это артефакт gcc 16 +
UBSan в `format`/`chrono`, к i2pd-логике отношения не имеет; в
`notes/i2pd-baseline.md` записано как известный шум.

Живой прогон `tests/live_i2pd_ssu2.rs` на этом стенде (2026-12-08,
00:02 UTC) зелёный: TokenRequest/Retry → SessionRequest → SessionCreated
→ SessionConfirmed → `established` с обеих сторон, наш `Termination`,
i2pd пишет `SSU2: Session with 127.0.0.1:… established`. В логе стенда
по сессии ни warning/error; единственный шум — `Destination: Can't
publish LeaseSet, no more floodfills found` (в изолированном стенде
флудфиллов нет, к нам не относится).

## Публикация адресов стенда для NTCP2 (2026-12-08, 00:24 UTC)

Для исходящего NTCP2 (Alice) нужен IV ответчика (`i` из опубликованного
NTCP2-адреса): без него `SessionRequest` не обфусцировать. Стенд же
запускался с `--nat`, поэтому i2pd не брал `address4` и писал в RI
неопубликованный NTCP2 (`caps`, `s`, `v` без `i`) — наш тест падал с
«no published NTCP2 address».

Что изменено в стенде:

- в `ssu2.conf` добавлен `nat = false` (при `nat = false` i2pd берёт
  `address4`/`host` для внешнего адреса, `RouterContext.cpp:127-157`);
- из `run-ssu2.sh` убран `--nat` (это `bool_switch`, `--nat=false` он не
  принимает);
- один раз удалён `datadir/router.info`: при старте i2pd переиспользует
  сохранённый RI (`RouterContext.cpp:1201-1215`) и не пересобирает
  адреса, поэтому одних правок конфига недостаточно.

Теперь в RI стенда опубликованы и NTCP2 (`127.0.0.1:12346`, с `i`), и
SSU2 (`127.0.0.1:12345`). Живые прогоны (2026-12-08, 00:25 UTC):

- `tests/live_i2pd_ntcp2.rs` — зелёный: SessionRequest → SessionCreated →
  SessionConfirmed → data phase, RI в обе стороны;
- `tests/live_i2pd_ssu2.rs` — по-прежнему зелёный (опубликованный
  SSU2-адрес проверку `published host == peer` проходит: 127.0.0.1).

Заодно наш разбор RI приведён к i2pd: неопубликованный NTCP2-адрес
(без `i`) больше не выбрасывается, а `published` для NTCP2 считается по
наличию `i` — см. `notes/todo`, итерация 18.

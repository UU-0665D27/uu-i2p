# Сеть из нескольких i2pd в network namespaces

Лаборатория для проверки uu-i2p против **сети** роутеров, а не одного
стенда: `run_netns_lab.sh` поднимает N независимых i2pd в отдельных
network namespace'ах, соединяет их veth-линками через bridge и даёт
части узлов роль флудфилла. Нужна там, где одиночный i2pd
(`~/.local/opt/i2pd-uu/run-ssu2.sh`) принципиально не работает как
собеседник:

- он не флудфилл, поэтому `DatabaseStore`/`DatabaseLookup` для чужих
  ключей никуда не идут, а `GetClosestFloodfill` возвращает пусто
  (`Destination.cpp:660-760`, `Router: Can't find floodfill to publish
  our RouterInfo`);
- в его netDb нет других роутеров, поэтому нельзя проверить выбор
  следующего хопа, транзитные туннели, публикацию `LeaseSet2`
  ближайшему флудфиллу и ответы на `DatabaseLookup`;
- нельзя воспроизвести «плохую сеть» (задержка/потери на линках).

## Откуда идея

У yggdrasil-go есть `misc/run-schannel-netns` и `misc/run-twolink-test`:
каждый узел — `ip netns`, между узлами `veth`, на линках `tc qdisc ...
tbf` ограничивает полосу. Это ровно та модель, которая нужна и здесь:
настоящие процессы, настоящие сокеты, изолированные адреса.

Отличия нашей реализации:

- **без root**: весь стенд живёт внутри `unshare -Urn` (user+net
  namespace), поэтому `ip netns add` заменён на pid-адресуемые
  namespace'ы (`unshare -n` + `nsenter -t PID -n`). На этой машине
  работает без sudo; проверка — `unshare -Urn ip link add ...`;
- **общий L2-сегмент** через bridge `uulab0` вместо full-mesh отдельных
  подсетей: i2pd публикует только один адрес на транспорт, поэтому
  «LAN» из узлов `10.66.0.1x/24` ближе к реальности, чем узел с десятью
  адресами. При этом `tc netem` можно вешать на каждый veth-port
  отдельно (`--delay-ms`);
- **засев netDb файлами**: reseed-файл i2pd требует подписи, а netDb
  читается только на старте (`NetDb::Load`, `NetDb.cpp:625-640`;
  `HashedStorage::Traverse` обходит `netDb/` рекурсивно и подхватывает
  обычные `*.ri`-файлы). Поэтому стенд стартует в два этапа (ниже).

Скрипт лежит в корне: `run_netns_lab.sh`, рядом с
`run_test_live_i2pd_ntcp2.sh`. Логи и datadir — в
`/tmp/opencode/uu-i2p-netns-lab` (переопределяется `--workdir`).

## Два этапа

1. все узлы поднимаются с пустым `netDb`, пишут свой `router.info`;
2. стенд останавливает их, копирует RI соседей в
   `<datadir>/netDb/seed-nX.ri` и перезапускает.

После второго старта в логе видно, что netDb загрузился:

```
NetDb: 3 routers loaded (2 floodfils)
```

Дальше i2pd сам звонит соседям, строит сессии SSU2/NTCP2, транзитные
туннели и публикует RouterInfo/LeaseSet. Фаза 1 не выбрасывается: её
лог сохраняется как `log.phase1`.

Остановка — по pid-файлам, которые i2pd пишет в свой datadir
(`--pidfile <datadir>/i2pd.pid`). `killall` не используется: asan-сборка
на `SIGTERM`/`killall` зависает. `down` читает pid-файлы и делает
`kill -9`; namespace'ы держат процессы `sleep`, их pid'ы лежат в
`<node>/holder.pid`.

## Запуск

```sh
# 4 узла, узлы 1 и 2 — флудфиллы; после сводки стенд гаснет
./run_netns_lab.sh up --i2pd ~/Documents/o/code/c/I2PD/i2pd_asan_ubsan_3.0.0-245-gc536494c

# оставить работать, чтобы цепляться нашим роутером / смотреть логи
./run_netns_lab.sh up --keep --i2pd ... --nodes 6 --floodfills 1,3,5

# «плохая сеть»: netem-задержка на каждом линке
./run_netns_lab.sh up --delay-ms 50 --i2pd ...

./run_netns_lab.sh status
./run_netns_lab.sh down
```

Полезные параметры: `--nodes`, `--floodfills 1,2`, `--delay-ms`,
`--settle` (сколько ждать сессий/туннелей после рестарта; по умолчанию
80 с — SSU2 после первого 5-секундного таймаута повторяет попытку
примерно через минуту), `--keep`, `--run SEC`, `--loglevel`.

В сводке по каждому узлу: адрес, роль, число установленных SSU2- и
NTCP2-сессий, созданных транзитных туннелей и загруженных RI.

## Что смотреть в логах

Узел без флудфиллов в netDb ругается штатно (это и есть проверка, что
netDb не засеялся):

```
Router: Can't find floodfill to publish our RouterInfo
```

Признаки живой сети:

```
SSU2: Session with 10.66.0.12:12345 (...) established
NTCP2: Connected to 10.66.0.13:12346 (...)
TransitTunnel: gateway ... created
NetDb: RouterInfo added: ...
```

Прогон 2026-12-08, 4 узла (`1,2` — флудфиллы), 80 с после рестарта:

```
узел ip          роль   ssu2   ntcp2  транзит netDb   RI
n1   10.66.0.11  да       1      0      6      3       851
n2   10.66.0.12  да       1      0     13      3       851
n3   10.66.0.13  нет     3      0      8      3       803
n4   10.66.0.14  нет     1      0      8      3       804
```

`netDb` — сколько RI загружено на старте (3 = все соседи), `транзит` —
созданные `TransitTunnel`, то есть сеть реально используется как
транзитная. Узлы без сессии в первую минуту — норма: SSU2 сначала
ждёт 5 с, потом повторяет.

## Наш роутер в лаборатории

`examples/uu-i2p-router-i2pd` теперь понимает `UU_I2P_LAB_IP`: адрес,
на который биндятся UDP/TCP-сокеты и который публикуется в RI (без
переменной — прежний loopback). Это позволяет запустить наш `Router`
внутри узла лаборатории:

```sh
# в одном терминале
./run_netns_lab.sh up --keep --nodes 3 --floodfills 1,2 --i2pd ...
# в другом (пока стенд жив) — команда печатается в сводке
nsenter -t <holder-pid> -n -- env UU_I2P_LAB_IP=10.66.0.14 \
    UU_I2P_FLOODFILL=0 RUST_LOG=uu_i2p=info \
    ./target/debug/examples/uu-i2p-router-i2pd \
    /tmp/opencode/uu-i2p-netns-lab/n1/router.info 10.66.0.11:12345 --secs 60
```

Скрипт умеет и сам добавить такой узел: `--uu` (плюс `--uu-bin`,
`--uu-secs`, `--uu-floodfill`, `--uu-ntcp2`) — он берёт RI первого
флудфилла, поднимает наш роутер в отдельном namespace'е
`10.66.0.<nodes+1>` и пишет его вывод в `<workdir>/uu.log`.

Первый прогон (3 i2pd + `--uu`, 25 с) — наш роутер полноценный участник
сети:

```
Сессий установлено: 2
I2NP принято: DatabaseLookup=0 DatabaseStore=1 прочих=22 | RI в netDb=2
```

в логе — `ShortTunnelBuild`/`TunnelData` от обоих i2pd, роли
`Transit`/`InboundGateway`/`OutboundEndpoint`, подтверждение публикации
своего RI (`публикация своего RouterInfo подтверждена`).

При этом всплыл настоящий пробел: на часть транзитных сообщений роутер
отвечал `ssu2 pool: no session for peer`. В i2pd
`Transports::PostMessages` (`Transports.cpp:497-540`) при отсутствии
сессии создаёт `Peer` и **звонит сам** по RI из netDb. Пробел закрыт
итерацией 24: `Router::send_to_peer` делает то же самое для транзита и
тиковых отправок (см. `notes/todo`). Повторный прогон с `--uu` —
`no session for peer` ноль вхождений.

Заодно лаборатория вскрыла нашу ошибку в разборе `RouterInfo`-блока:
`from` брался из сессии, хотя в data-фазе блок может нести RI третьей
стороны (`PeerTest` msg 2/3), и `DatabaseStore` уходил с чужим ключом.
Теперь `from` — identity самого RI, как в `SSU2Session.cpp:2009-2039`
и `NTCP2.cpp:1331-1352`.

## Клиентский поиск `LeaseSet2` в лаборатории

`--server-tunnel N` поднимает на узле N серверный туннель i2pd
(`tunnels.conf`: `type = server`, `keys = srv.dat`). i2pd сам создаёт
destination, поднимает его туннели и публикует `LeaseSet2` — это цель,
которую есть у кого спросить.

`--uu-lease-set N` (вместе с `--uu`) передаёт нашему роутеру
`--lease-set <b32>` этого destination'а: пример включает свой destination
и пул туннелей, публикует свой `LeaseSet2` и ищет чужой через
destination-слой (`notes/todo`, итерация 29).

```sh
./run_netns_lab.sh up --keep --nodes 3 --floodfills 1,2 \
    --server-tunnel 3 --uu --uu-lease-set 3 --i2pd .../i2pd_asan_ubsan_...
```

Перед стартом нашего роутера скрипт ждёт, пока `LeaseSet2` цели появится
в netDb всех флудфиллов (`wait_lease_set_published`): без этого запрос
уходит раньше публикации, флудфиллы отвечают `DatabaseSearchReply`, и
клиент по правилам i2pd сдаётся, исчерпав флудфиллы. Признак успеха в
`<workdir>/uu.log`:

```
LeaseSet2 получен: 619 байт, истекает через 565 с; в клиентском кэше 1
```

Живой прогон вскрыл расхождение: `send_lease_set_lookup` выбирал
флудфилла по сырому адресу destination'а, а i2pd
`NetDb::GetClosestFloodfill` переводит его в суточный routing key
(`NetDb.cpp:1322,1338`). Исправлено — запрос теперь идёт к тому же
флудфиллу, у которого лежит LS (публикация своего LS уже считала
routing key).

## Ограничения и хвосты

- `--uu` запускает демонстрационный пример: он по-прежнему дёргает
  HTTP-прокси i2pd (`127.0.0.1:4445`), в лаборатории это просто
  «прокси не ответил». Для полноценного узла-роутера нужен отдельный
  бинарник без демо-сценария.
- Полная публикация `LeaseSet2` нашего destination'а включается только
  флагом `--lease-set` (вместе с пулом туннелей); сам по себе `--uu`
  остаётся роутером без destination'а.
- `SSU2` между узлами иногда стартует со второй попытки: в логе
  мелькает `SSU2: Unexpected message type 227 instead 9` (пришёл не
  `SessionConfirmed`, а пакет с другой маской заголовка). Через ~70 с
  сессия всё равно устанавливается; на NTCP2 это не влияет. Если
  предупреждение станет регулярным — разбирать в `notes/i2pd-bugs.md`.
- Стенд не переживает `SIGKILL` скрипта: i2pd демонизируется, поэтому
  после аварии нужен `./run_netns_lab.sh down` (или `pkill -9` по
  pid-файлам).

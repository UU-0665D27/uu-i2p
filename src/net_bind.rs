//! Открытие TCP-listener'а так, как это делает `boost::asio` в i2pd.
//!
//! `NTCP2Server::Start` (`NTCP2.cpp:1802-1866`) держит **два**
//! acceptor'а: v4 (если в `RouterInfo` есть опубликованный v4-адрес) и
//! v6 (если есть v6- или mesh-адрес). Для v6 он явно выставляет
//! `v6_only (true)` и `reuse_address (true)`
//! (`NTCP2.cpp:1834-1836`), поэтому оба acceptor'а живут на одном порту.
//!
//! `std::net::TcpListener::bind` опцию `IPV6_V6ONLY` не выставляет: при
//! `net.ipv6.bindv6only = 0` (дефолт Linux) сокет на `[::]` занимает и
//! IPv4-адреса, и второй bind на `0.0.0.0` того же порта падает с
//! `EADDRINUSE`. Поэтому сокет создаётся через `socket2`.
//!
//! Шов — [`bind_tcp`]: тесты (`tests/net_bind.rs`) проверяют, что
//! v4/v6-listener'ы делят порт, а v6-сокет не принимает v4-mapped
//! соединения.

use std::io;
use std::net::SocketAddr;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;

/// Backlog по умолчанию: `boost::asio` использует `SOMAXCONN`,
/// `tokio` — 1024; для наших нагрузок разницы нет.
const BACKLOG: i32 = 1024;

/// Открывает TCP-listener на `addr`.
///
/// Вызывать из контекста tokio-рантайма: [`TcpListener::from_std`]
/// регистрирует сокет в реакторе.
///
/// Для IPv6-адреса выставляет `IPV6_V6ONLY = 1` и `SO_REUSEADDR = 1`,
/// как v6-acceptor i2pd (`NTCP2.cpp:1834-1836`); для IPv4 — только
/// `SO_REUSEADDR` (`boost::asio::ip::tcp::acceptor` с endpoint'ом
/// выставляет его сам).
///
/// # Errors
///
/// Ошибки `socket (2)`/`bind (2)`/`listen (2)` — пробрасываются как есть
/// (`AddrInUse`, `AddrNotAvailable`, `PermissionDenied` и т.п.).
pub fn bind_tcp(addr: SocketAddr) -> io::Result<TcpListener> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(BACKLOG)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

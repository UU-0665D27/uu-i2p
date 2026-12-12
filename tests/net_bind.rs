//! Тесты открытия TCP-listener'ов (`src/net_bind.rs`).
//!
//! `IPV6_V6ONLY` — то, что позволяет i2pd держать v4- и v6-acceptor'ы на
//! одном порту (`NTCP2.cpp:1834-1836`). `std::net::TcpListener::bind`
//! этой опции не выставляет.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::net::TcpStream;
use uu_i2p::net_bind;

/// Окружение без IPv6 (контейнер/CI) — тест пропускается.
fn v6_unavailable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::AddrNotAvailable | io::ErrorKind::Unsupported
    )
}

#[tokio::test]
async fn v4_and_v6_listeners_share_a_port() {
    // Сценарий i2pd: v4-acceptor на `0.0.0.0:port` и v6-acceptor на
    // `[::]:port` одновременно.
    let v4 = net_bind::bind_tcp("0.0.0.0:0".parse().expect("addr")).expect("v4 bind");
    let port = v4.local_addr().expect("local_addr").port();
    let v6 = match net_bind::bind_tcp(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)) {
        Ok(listener) => listener,
        Err(error) if v6_unavailable(&error) => return,
        Err(error) => panic!("v6 bind: {error}"),
    };
    let v6_addr = v6.local_addr().expect("local_addr");
    assert!(v6_addr.is_ipv6());
    assert_eq!(v6_addr.port(), port);
}

#[tokio::test]
async fn v6_listener_is_v6_only() {
    // Без `IPV6_V6ONLY` соединение на `127.0.0.1:<порт>` попало бы в
    // этот же сокет. С опцией IPv4-адреса у него нет — `connect`
    // получает отказ.
    let v6 = match net_bind::bind_tcp("[::]:0".parse().expect("addr")) {
        Ok(listener) => listener,
        Err(error) if v6_unavailable(&error) => return,
        Err(error) => panic!("v6 bind: {error}"),
    };
    let port = v6.local_addr().expect("local_addr").port();
    let result = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await;
    assert!(
        result.is_err(),
        "v6-only сокет не должен принимать v4-mapped соединения"
    );
}

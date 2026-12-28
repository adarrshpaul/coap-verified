//! UDP that knows which address of this computer each datagram came to. The answer must go out from
//! the same address. Else, on a computer with more than one address, the system selects one, and
//! the NAT router or the DTLS stack of the device drops the answer.

use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};

use quinn_udp::{RecvMeta, Transmit, UdpSockRef, UdpSocketState};
use tokio::io::Interest;

/// The way to a device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Route {
    pub peer: SocketAddr,
    /// The address of this computer that the device uses. `None` if the system did not tell.
    pub local: Option<IpAddr>,
    /// The gateway that received the datagram, if it was not this one.
    pub via: Option<SocketAddr>,
}

impl From<SocketAddr> for Route {
    fn from(peer: SocketAddr) -> Self {
        Self {
            peer,
            local: None,
            via: None,
        }
    }
}

pub struct UdpSocket {
    socket: tokio::net::UdpSocket,
    state: UdpSocketState,
}

impl UdpSocket {
    pub async fn bind(address: SocketAddr) -> io::Result<Self> {
        let socket = tokio::net::UdpSocket::bind(address).await?;
        let state = UdpSocketState::new(UdpSockRef::from(&socket))?;
        // Linux has space for about 220 small datagrams, too few if all devices of a plant come back
        // at the same moment. The system can give less than this.
        let _ = state.set_recv_buffer_size(UdpSockRef::from(&socket), 4 << 20);
        Ok(Self { socket, state })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Returns the bytes and the size of each datagram in them: Linux can join datagrams of one
    /// sender that have the same size.
    pub async fn receive(&self, buf: &mut [u8]) -> io::Result<(usize, usize, Route)> {
        let mut meta = [RecvMeta::default()];
        self.socket
            .async_io(Interest::READABLE, || {
                let mut parts = [IoSliceMut::new(buf)];
                let socket = UdpSockRef::from(&self.socket);
                self.state.recv(socket, &mut parts, &mut meta)
            })
            .await?;
        let [m] = meta;
        let route = Route {
            peer: m.addr,
            // An answer cannot come from a group address.
            local: m.dst_ip.filter(|ip| {
                let broadcast = matches!(ip, IpAddr::V4(ip) if ip.is_broadcast());
                !ip.is_multicast() && !broadcast
            }),
            via: None,
        };
        Ok((m.len, m.stride.max(1), route))
    }

    pub async fn send(&self, bytes: &[u8], to: SocketAddr, from: Option<IpAddr>) -> io::Result<()> {
        let transmit = Transmit {
            destination: to,
            ecn: None,
            contents: bytes,
            segment_size: None,
            src_ip: from,
        };
        self.socket
            .async_io(Interest::WRITABLE, || {
                self.state
                    .try_send(UdpSockRef::from(&self.socket), &transmit)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Linux has all addresses of 127.0.0.0/8. Other systems have one, so they test less.
    #[tokio::test]
    async fn the_answer_comes_from_the_address_that_got_the_question() {
        let server = UdpSocket::bind(([0, 0, 0, 0], 0).into()).await.unwrap();
        let port = server.local_addr().unwrap().port();
        let hosts: &[u8] = if cfg!(target_os = "linux") {
            &[1, 2, 3, 77]
        } else {
            &[1]
        };
        for &host in hosts {
            let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let target = SocketAddr::from(([127, 0, 0, host], port));
            client.send_to(b"hi", target).await.unwrap();
            let mut buf = [0; 100];
            let (len, _, route) = server.receive(&mut buf).await.unwrap();
            assert_eq!((len, route.peer), (2, client.local_addr().unwrap()));
            assert_eq!(route.local, Some(target.ip()));
            server.send(b"ok", route.peer, route.local).await.unwrap();
            let (_, from) = client.recv_from(&mut buf).await.unwrap();
            assert_eq!(from, target);
        }
    }

    #[tokio::test]
    async fn joined_datagrams_can_be_split() {
        let server = UdpSocket::bind(([127, 0, 0, 1], 0).into()).await.unwrap();
        let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for i in 0..20u8 {
            let to = server.local_addr().unwrap();
            client.send_to(&[i; 30], to).await.unwrap();
        }
        let mut seen = Vec::new();
        let mut buf = vec![0; 65536];
        while seen.len() < 20 {
            let (len, stride, _) = server.receive(&mut buf).await.unwrap();
            seen.extend(buf[..len].chunks(stride).map(|d| (d.len(), d[0])));
        }
        assert_eq!(seen, (0..20).map(|i| (30, i)).collect::<Vec<_>>());
    }
}

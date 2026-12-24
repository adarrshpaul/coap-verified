//! Several gateways behind one UDP load balancer.
//!
//! The balancer selects a gateway from the address of the device. After the address changes, the
//! datagrams arrive at a gateway that does not have the DTLS session. OpenSSL cannot move a session
//! to a different process, so the datagram goes to the owner instead. The connection ID begins with
//! the ID of the owner. The answer goes back the same way, because the NAT router of the device and
//! the balancer accept it only from there.
//!
//! Gateways find each other with a signed message each second. Datagrams of devices stay encrypted
//! between the gateways, and each frame is signed.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::memcmp;
use openssl::pkey::{PKey, Private};
use openssl::rand::rand_bytes;
use openssl::sign::Signer;

use crate::cid;
use crate::net::Route;

pub const ID_LEN: usize = 3;
pub type NodeId = [u8; ID_LEN];

const TAG: usize = 16;
/// Kind and time.
const HEADER: usize = 9;
/// Clocks can differ by this many seconds. An older frame is a copy.
const MAX_AGE: u64 = 30;
/// A gateway that is silent for this time has stopped.
const SILENT: Duration = Duration::from_secs(5);
const MAX_PEERS: usize = 1000;
/// A gateway that stops leaves DNS first and then ends its exchanges. Until then it needs its peers.
const KEEP_ADDRESS: Duration = Duration::from_secs(60);

#[derive(Debug, PartialEq, Eq)]
pub enum Frame<'a> {
    Hello(NodeId),
    /// A datagram of a device, for the owner of its session.
    ToOwner(Route, &'a [u8]),
    /// An answer for a device, for the gateway that has the way to it.
    ToDevice(Route, &'a [u8]),
}

pub struct Cluster {
    key: PKey<Private>,
    id: NodeId,
    peers: HashMap<NodeId, (SocketAddr, Instant)>,
}

fn put_address(out: &mut Vec<u8>, ip: Option<IpAddr>) {
    match ip {
        None => out.push(0),
        Some(IpAddr::V4(ip)) => {
            out.push(4);
            out.extend(ip.octets());
        }
        Some(IpAddr::V6(ip)) => {
            out.push(16);
            out.extend(ip.octets());
        }
    }
}

fn take_address(bytes: &[u8]) -> Option<(Option<IpAddr>, &[u8])> {
    let (&len, rest) = bytes.split_first()?;
    let (ip, rest) = rest.split_at_checked(usize::from(len))?;
    let ip = match len {
        0 => None,
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(ip).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(ip).ok()?)),
        _ => return None,
    };
    Some((ip, rest))
}

fn unix_time() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |d| d.as_secs())
}

impl Cluster {
    pub fn new(key: &[u8]) -> Result<Self, ErrorStack> {
        let mut id = [0; ID_LEN];
        rand_bytes(&mut id)?;
        Ok(Self {
            key: PKey::hmac(key)?,
            id,
            peers: HashMap::new(),
        })
    }

    /// New for each process: the sessions of the process before are gone.
    pub fn id(&self) -> NodeId {
        self.id
    }

    pub fn len(&self) -> usize {
        self.peers.len()
    }

    /// The owner of the session, if this datagram has a connection ID of a different gateway.
    pub fn owner(&self, datagram: &[u8]) -> Option<SocketAddr> {
        let cid = cid::of(datagram)?;
        let id = NodeId::try_from(&cid[..ID_LEN]).ok()?;
        Some(self.peers.get(&id)?.0)
    }

    fn tag(&self, body: &[u8]) -> Result<Vec<u8>, ErrorStack> {
        let mut signer = Signer::new(MessageDigest::sha256(), &self.key)?;
        signer.update(body)?;
        let mut tag = signer.sign_to_vec()?;
        tag.truncate(TAG);
        Ok(tag)
    }

    pub fn pack(&self, frame: &Frame) -> Result<Vec<u8>, ErrorStack> {
        self.pack_at(frame, unix_time())
    }

    fn pack_at(&self, frame: &Frame, time: u64) -> Result<Vec<u8>, ErrorStack> {
        let (kind, content) = match frame {
            Frame::Hello(_) => (1, None),
            Frame::ToOwner(r, d) => (2, Some((r, d))),
            Frame::ToDevice(r, d) => (3, Some((r, d))),
        };
        let mut out = vec![kind];
        out.extend(time.to_be_bytes());
        if let Frame::Hello(id) = frame {
            out.extend(id);
        }
        if let Some((route, datagram)) = content {
            put_address(&mut out, Some(route.peer.ip()));
            out.extend(route.peer.port().to_be_bytes());
            put_address(&mut out, route.local);
            out.extend(*datagram);
        }
        let tag = self.tag(&out)?;
        out.extend(tag);
        Ok(out)
    }

    /// `None` for a frame that no gateway of this cluster made, or that is old.
    fn unpack<'a>(&self, from: SocketAddr, bytes: &'a [u8]) -> Option<Frame<'a>> {
        let (body, tag) = bytes.split_at_checked(bytes.len().checked_sub(TAG)?)?;
        let (header, rest) = body.split_at_checked(HEADER)?;
        let expected = self.tag(body).ok()?;
        if expected.len() != tag.len() || !memcmp::eq(&expected, tag) {
            return None;
        }
        let time = u64::from_be_bytes(header[1..].try_into().ok()?);
        if time.abs_diff(unix_time()) > MAX_AGE {
            return None;
        }
        if header[0] == 1 {
            return Some(Frame::Hello(rest.try_into().ok()?));
        }
        let (ip, rest) = take_address(rest)?;
        let (port, rest) = rest.split_at_checked(2)?;
        let (local, datagram) = take_address(rest)?;
        let mut route = Route {
            peer: SocketAddr::new(ip?, u16::from_be_bytes([port[0], port[1]])),
            local,
            via: None,
        };
        match header[0] {
            2 => {
                route.via = Some(from);
                Some(Frame::ToOwner(route, datagram))
            }
            3 => Some(Frame::ToDevice(route, datagram)),
            _ => None,
        }
    }

    /// Remembers a gateway. A gateway never changes its address, so a hello with the ID of a live
    /// gateway from a different address is a copy.
    fn hello(&mut self, id: NodeId, from: SocketAddr, now: Instant) {
        let ok = match self.peers.get(&id) {
            Some((address, seen)) => *address == from || now.duration_since(*seen) >= SILENT,
            None => self.peers.len() < MAX_PEERS,
        };
        if ok && id != self.id {
            self.peers.insert(id, (from, now));
        }
    }

    /// Processes one datagram from the port between gateways. Returns a frame with a datagram of a
    /// device, if there is one.
    pub fn receive<'a>(
        &mut self,
        from: SocketAddr,
        bytes: &'a [u8],
        list: &Addresses,
        now: Instant,
    ) -> Option<Frame<'a>> {
        if !list.contains(from.ip()) {
            return None;
        }
        let frame = self.unpack(from, bytes)?;
        if let Frame::Hello(id) = frame {
            self.hello(id, from, now);
            return None;
        }
        Some(frame)
    }

    pub fn tick(&mut self, now: Instant) {
        self.peers
            .retain(|_, (_, seen)| now.duration_since(*seen) < SILENT);
    }
}

/// The addresses from the list of gateways. The signature of a frame does not cover the address of
/// its sender, so a frame from a different machine is a copy.
#[derive(Default)]
pub struct Addresses(HashMap<(usize, SocketAddr), Instant>);

impl Addresses {
    /// Stores one DNS answer for the name with this index. `None`: the lookup failed, which must
    /// not end the cluster.
    pub fn update(&mut self, name: usize, answer: Option<Vec<SocketAddr>>, now: Instant) {
        match answer {
            Some(found) => self.0.extend(found.into_iter().map(|a| ((name, a), now))),
            None => {
                let known = self.0.iter_mut().filter(|((n, _), _)| *n == name);
                known.for_each(|(_, seen)| *seen = now);
            }
        }
        self.0
            .retain(|_, seen| now.duration_since(*seen) < KEEP_ADDRESS);
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.0.keys().any(|(_, a)| a.ip().to_canonical() == ip)
    }

    pub fn all(&self) -> HashSet<SocketAddr> {
        self.0.keys().map(|(_, a)| *a).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route() -> Route {
        Route {
            peer: "[2001:db8::1]:7".parse().unwrap(),
            local: Some([10, 0, 0, 1].into()),
            via: None,
        }
    }

    #[test]
    fn frames_go_both_ways_and_each_changed_bit_is_refused() {
        let a = Cluster::new(&[1; 32]).unwrap();
        let from: SocketAddr = "10.0.0.9:5685".parse().unwrap();
        let to_owner = Route {
            via: Some(from),
            ..route()
        };
        for (sent, expected) in [
            (Frame::Hello([1, 2, 3]), Frame::Hello([1, 2, 3])),
            (
                Frame::ToOwner(route(), b"x"),
                Frame::ToOwner(to_owner, b"x"),
            ),
            (Frame::ToDevice(route(), b""), Frame::ToDevice(route(), b"")),
        ] {
            let good = a.pack(&sent).unwrap();
            assert_eq!(a.unpack(from, &good), Some(expected));
            for bit in 0..good.len() * 8 {
                let mut bad = good.clone();
                bad[bit / 8] ^= 1 << (bit % 8);
                assert_eq!(a.unpack(from, &bad), None, "bit {bit}");
            }
            for len in 0..good.len() {
                assert_eq!(a.unpack(from, &good[..len]), None);
            }
            assert_eq!(Cluster::new(&[2; 32]).unwrap().unpack(from, &good), None);
            for time in [unix_time() - MAX_AGE - 1, unix_time() + MAX_AGE + 5, 0] {
                let old = a.pack_at(&sent, time).unwrap();
                assert_eq!(a.unpack(from, &old), None, "a copied frame");
            }
        }
    }

    #[test]
    fn signed_frames_with_wrong_content_do_not_panic() {
        let a = Cluster::new(&[1; 32]).unwrap();
        for kind in 0..5u8 {
            for fill in [0, 4, 16, 255] {
                for len in 0..60 {
                    let mut body = vec![kind];
                    body.extend(unix_time().to_be_bytes());
                    body.extend(vec![fill; len]);
                    let tag = a.tag(&body).unwrap();
                    body.extend(tag);
                    let _ = a.unpack(([1, 1, 1, 1], 1).into(), &body);
                }
            }
        }
    }

    #[test]
    fn only_listed_addresses_are_gateways() {
        let (mut list, start) = (Addresses::default(), Instant::now());
        let at = |s: u64| start + Duration::from_secs(s);
        let a: SocketAddr = "10.0.0.2:5685".parse().unwrap();
        let b: SocketAddr = "10.0.0.3:5685".parse().unwrap();
        assert!(!list.contains(a.ip()));
        list.update(0, Some([a, b].to_vec()), start);
        // A socket for IPv4 and IPv6 shows IPv4 senders in this form.
        assert!(list.contains("::ffff:10.0.0.2".parse().unwrap()));
        assert!(!list.contains("10.0.0.66".parse().unwrap()));
        // A gateway that stops can still finish. Then its address can belong to somebody else.
        list.update(0, Some([b].to_vec()), at(59));
        assert!(list.contains(a.ip()));
        list.update(0, Some([b].to_vec()), at(61));
        assert!(!list.contains(a.ip()) && list.contains(b.ip()));
        // DNS does not work for a long time, and the other name still works.
        for s in (90..900).step_by(30) {
            list.update(0, None, at(s));
            list.update(1, Some([a].to_vec()), at(s));
        }
        assert_eq!(list.all(), HashSet::from([a, b]));
    }

    #[test]
    fn a_copied_frame_from_another_machine_does_nothing() {
        let (mut a, b) = (
            Cluster::new(&[1; 32]).unwrap(),
            Cluster::new(&[1; 32]).unwrap(),
        );
        let (mut list, now) = (Addresses::default(), Instant::now());
        let real: SocketAddr = "10.0.0.2:5685".parse().unwrap();
        let other: SocketAddr = "10.0.0.66:5685".parse().unwrap();
        list.update(0, Some([real].to_vec()), now);
        let hello = b.pack(&Frame::Hello(b.id())).unwrap();
        let data = b.pack(&Frame::ToOwner(route(), b"x")).unwrap();
        // The receiver does not know this gateway yet.
        assert_eq!(a.receive(other, &hello, &list, now), None);
        assert_eq!(a.len(), 0);
        assert_eq!(a.receive(other, &data, &list, now), None);
        assert_eq!(a.receive(real, &hello, &list, now), None);
        assert_eq!(a.len(), 1);
        assert!(a.receive(real, &data, &list, now).is_some());
    }

    #[test]
    fn the_owner_is_known_until_it_is_silent() {
        let (mut a, now) = (Cluster::new(&[1; 32]).unwrap(), Instant::now());
        let b: SocketAddr = "10.0.0.2:5685".parse().unwrap();
        let mut datagram = [0; 40];
        datagram[0] = cid::TLS12_CID;
        datagram[11..14].copy_from_slice(&[9, 9, 9]);
        assert_eq!(a.owner(&datagram), None);
        a.hello([9, 9, 9], b, now);
        assert_eq!(a.owner(&datagram), Some(b));
        a.hello([9, 9, 9], "10.0.0.66:5685".parse().unwrap(), now);
        assert_eq!(a.owner(&datagram), Some(b), "a copied hello");
        a.hello(a.id(), b, now);
        assert_eq!(a.len(), 1, "a gateway is not its own peer");
        a.tick(now + SILENT);
        assert_eq!(a.owner(&datagram), None);
        let new = "10.0.0.4:5685".parse().unwrap();
        a.hello([9, 9, 9], new, now + SILENT);
        assert_eq!(a.owner(&datagram), Some(new));
    }
}

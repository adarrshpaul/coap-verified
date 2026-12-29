//! Counts the memory that a DTLS server reserves for one datagram. That shows its work, and is the
//! same on each computer. One test function: the counter belongs to the whole process.
#![cfg(feature = "dtls")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use coap_verified::dtls::{DtlsClient, DtlsServer, Limits, ServerEvent};

struct Counter;
static RESERVED: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counter {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        RESERVED.fetch_add(l.size(), Relaxed);
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
    }
}

#[global_allocator]
static HEAP: Counter = Counter;

const KEY: &[u8] = b"0123456789abcdef";

/// Where the cookie of a hello starts, and how long it is.
fn cookie(hello: &[u8]) -> (usize, usize) {
    let length = 25 + 35 + usize::from(hello[25 + 34]);
    (length + 1, usize::from(hello[length]))
}

#[test]
fn a_false_cookie_is_not_more_work_than_no_cookie() {
    let mut server = DtlsServer::<u32>::new(Limits::default(), |_| Some(KEY.to_vec()), 0).unwrap();
    let mut device = DtlsClient::new(b"lamp", KEY, 0).unwrap();
    let first = device.transmit().unwrap();
    server.receive(1, &first, 0);
    device.receive(&server.transmit().unwrap().1, 0);
    let second = device.transmit().unwrap();
    let (at, len) = cookie(&second);
    assert_eq!(len, 32);

    // Each datagram has a different sender address.
    let mut address = 100;
    let mut work = |server: &mut DtlsServer<u32>, datagram: &[u8]| {
        let before = RESERVED.load(Relaxed);
        for _ in 0..50 {
            address += 1;
            server.receive(address, datagram, 0);
            let (to, question) = server.transmit().expect("a question for the cookie");
            assert!(to == address && question[13] == 3 && question.len() <= datagram.len());
            assert_eq!((server.transmit(), server.event()), (None, None));
        }
        (RESERVED.load(Relaxed) - before) / 50
    };
    let plain = work(&mut server, &first);
    // The attacker chooses the number of the message: so many hellos came before this one.
    for number in [0, 1, 4, 200] {
        let mut wrong = second.clone();
        wrong[at] ^= 1;
        wrong[18] = number;
        let used = work(&mut server, &wrong);
        println!("number {number}: {used} bytes, without a cookie {plain}");
        assert!(used <= plain, "number {number}: {used} bytes, not {plain}");
    }

    // The correct cookie still works, and only from its own address.
    work(&mut server, &second);
    server.receive(1, &second, 0);
    while let Some((_, d)) = server.transmit() {
        device.receive(&d, 0);
    }
    while let Some(d) = device.transmit() {
        server.receive(1, &d, 0);
    }
    assert!(matches!(server.event(), Some(ServerEvent::Connected(..))));
}

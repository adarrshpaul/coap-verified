use coap_verified::connection::{Connection, ConnectionEvent, Limits};
use coap_verified::message::{Code, Type};
use coap_verified::option::OptionNumber as N;
use coap_verified::owned::{Message, OwnedOption};
use coap_verified::server::{Policy, Response};
use coap_verified::stream::StreamPacket;

fn default_ws() -> Connection {
    Connection::new_ws(Policy::default(), Limits::default())
}

fn ws_observe() -> Connection {
    Connection::new_ws(
        Policy::default(),
        Limits {
            max_observers: 8,
            ..Limits::default()
        },
    )
}

fn msg(code: Code, options: Vec<OwnedOption>, payload: &[u8]) -> Message {
    let mut m = Message::new(Type::Confirmable, code, 0);
    m.options = options;
    m.payload = payload.to_vec();
    m
}

fn pump(a: &mut Connection, b: &mut Connection) -> (Vec<ConnectionEvent>, Vec<ConnectionEvent>) {
    let (mut ea, mut eb) = (Vec::new(), Vec::new());
    loop {
        let out_a = a.take_frames();
        let out_b = b.take_frames();
        let moved = !out_a.is_empty() || !out_b.is_empty();
        for frame in out_a {
            assert_eq!(frame[0] >> 4, 0, "RFC 8323 WS frame MUST have Len=0");
            b.receive(&frame);
        }
        for frame in out_b {
            assert_eq!(frame[0] >> 4, 0, "RFC 8323 WS frame MUST have Len=0");
            a.receive(&frame);
        }
        let mut progressed = moved;
        while let Some(ev) = a.event() {
            ea.push(ev);
            progressed = true;
        }
        while let Some(ev) = b.event() {
            eb.push(ev);
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
    (ea, eb)
}

fn handshake(a: &mut Connection, b: &mut Connection) {
    let (ea, eb) = pump(a, b);
    assert!(ea.is_empty());
    assert!(eb.is_empty());
}

#[test]
fn ws_csm_ping_pong_and_frame_boundaries() {
    let mut a = default_ws();
    let mut b = default_ws();

    // Initial CSM is a single WebSocket binary frame with Len=0.
    let a_init = a.take_frames();
    assert_eq!(a_init.len(), 1);
    let csm = StreamPacket::parse_ws(&a_init[0]).unwrap();
    assert_eq!(csm.code, Code::CSM);
    assert!(a.output().is_empty(), "WS mode keeps TCP outbox empty");

    b.receive(&a_init[0]);
    for frame in b.take_frames() {
        a.receive(&frame);
    }
    assert!(a.event().is_none());
    assert!(b.event().is_none());

    // Two pings produce two separate frames rather than one concatenated stream.
    a.ping(&[1, 2]);
    a.ping(&[3, 4]);
    let frames = a.take_frames();
    assert_eq!(frames.len(), 2);
    for frame in &frames {
        b.receive(frame);
    }
    assert!(b.event().is_none(), "unexpected event on ping receiver");
    let pongs = b.take_frames();
    assert_eq!(pongs.len(), 2);
    for frame in &pongs {
        a.receive(frame);
    }
    assert_eq!(a.event(), Some(ConnectionEvent::Pong(vec![1, 2])));
    assert_eq!(a.event(), Some(ConnectionEvent::Pong(vec![3, 4])));
    assert!(a.event().is_none());
}

#[test]
fn ws_request_and_response() {
    let mut client = default_ws();
    let mut server = default_ws();
    handshake(&mut client, &mut server);

    let req_id = client
        .request(msg(Code::GET, vec![(N::URI_PATH, b"time".to_vec())], b""))
        .unwrap();
    let (_, server_events) = pump(&mut client, &mut server);
    assert_eq!(server_events.len(), 1);
    let ticket = match &server_events[0] {
        ConnectionEvent::Request(ticket, req) => {
            assert_eq!(req.method, Code::GET);
            assert_eq!(req.options, vec![(N::URI_PATH, b"time".to_vec())]);
            *ticket
        }
        other => panic!("expected request, got {other:?}"),
    };

    assert!(server.respond(ticket, &Response::content(0, b"12:00")));
    let (client_events, _) = pump(&mut client, &mut server);
    assert_eq!(client_events.len(), 1);
    match &client_events[0] {
        ConnectionEvent::Response(id, res) => {
            assert_eq!(*id, req_id);
            assert_eq!(res.code, Code::CONTENT);
            assert_eq!(res.payload, b"12:00");
        }
        other => panic!("expected response, got {other:?}"),
    }
}

#[test]
fn ws_large_bodies_block_and_bert() {
    let limits = Limits {
        max_message: 4096,
        max_body: 65536,
        ..Limits::default()
    };
    let mut client = Connection::new_ws(Policy::default(), limits.clone());
    let mut server = Connection::new_ws(Policy::default(), limits);
    handshake(&mut client, &mut server);

    let upload: Vec<u8> = (0u8..=255).cycle().take(15_000).collect();
    let download: Vec<u8> = (0u8..=255).rev().cycle().take(18_000).collect();

    let id = client
        .request(msg(
            Code::PUT,
            vec![(N::URI_PATH, b"large".to_vec())],
            &upload,
        ))
        .unwrap();
    let (_, se) = pump(&mut client, &mut server);
    assert_eq!(se.len(), 1);
    let ticket = match &se[0] {
        ConnectionEvent::Request(t, req) => {
            assert_eq!(req.payload, upload);
            *t
        }
        other => panic!("expected large PUT request, got {other:?}"),
    };

    assert!(server.respond(ticket, &Response::content(0, &download)));
    let (ce, _) = pump(&mut client, &mut server);
    assert_eq!(ce.len(), 1);
    match &ce[0] {
        ConnectionEvent::Response(got_id, res) => {
            assert_eq!(*got_id, id);
            assert_eq!(res.payload, download);
        }
        other => panic!("expected large response, got {other:?}"),
    }
}

#[test]
fn ws_observe_notify_and_cancel() {
    let mut client = default_ws();
    let mut server = ws_observe();
    handshake(&mut client, &mut server);

    let id = client
        .request(msg(
            Code::GET,
            vec![(N::OBSERVE, Vec::new()), (N::URI_PATH, b"obs".to_vec())],
            b"",
        ))
        .unwrap();
    let (_, se) = pump(&mut client, &mut server);
    let ticket = match &se[0] {
        ConnectionEvent::Request(t, _) => *t,
        other => panic!("expected observe request, got {other:?}"),
    };

    assert!(server.respond(ticket, &Response::content(0, b"v1").option(N::OBSERVE, &[])));
    let (ce, _) = pump(&mut client, &mut server);
    assert_eq!(server.observers().count(), 1);
    assert!(matches!(
        ce.as_slice(),
        [ConnectionEvent::Response(got_id, res)] if *got_id == id && res.payload == b"v1"
    ));

    assert!(server.notify(ticket, &Response::content(0, b"v2")));
    assert!(server.notify(ticket, &Response::content(0, b"v3")));
    let out = server.take_frames();
    assert_eq!(out.len(), 2, "each notification uses its own WS frame");
    for frame in out {
        client.receive(&frame);
    }
    let ce1 = client.event();
    let ce2 = client.event();
    assert!(matches!(ce1, Some(ConnectionEvent::Response(_, ref r)) if r.payload == b"v2"));
    assert!(matches!(ce2, Some(ConnectionEvent::Response(_, ref r)) if r.payload == b"v3"));

    client.cancel(id);
    let (ce, se) = pump(&mut client, &mut server);
    assert!(ce.is_empty());
    assert_eq!(se.len(), 1);
    assert_eq!(server.observers().count(), 0);
    assert!(!server.notify(ticket, &Response::content(0, b"v4")));
}

#[test]
fn ws_release_waits_for_open_requests() {
    let mut client = default_ws();
    let mut server = default_ws();
    handshake(&mut client, &mut server);

    let id = client
        .request(msg(Code::GET, vec![(N::URI_PATH, b"slow".to_vec())], b""))
        .unwrap();
    let (_, se) = pump(&mut client, &mut server);
    let ticket = match se[0] {
        ConnectionEvent::Request(t, _) => t,
        _ => panic!("expected request"),
    };

    client.release();
    let (ce, se) = pump(&mut client, &mut server);
    assert!(ce.is_empty());
    assert!(matches!(se.as_slice(), [ConnectionEvent::Released { .. }]));
    assert!(!server.is_finished(), "open request must finish first");

    assert!(server.respond(ticket, &Response::content(0, b"done")));
    let (ce, _) = pump(&mut client, &mut server);
    assert!(matches!(
        ce.as_slice(),
        [ConnectionEvent::Response(got_id, _)] if *got_id == id
    ));
    assert!(server.is_finished());
}

#[test]
fn ws_attack_wrong_length_field() {
    for bad_first in [0x10u8, 0x20, 0xd0, 0xe0, 0xf0] {
        let mut peer = default_ws();
        let csm = default_ws().take_frames().pop().unwrap();
        peer.receive(&csm);
        assert!(peer.event().is_none());
        let _ = peer.take_frames();

        peer.receive(&[bad_first, 0x01]);
        assert_eq!(
            peer.event(),
            Some(ConnectionEvent::Closed("wrong length field".into()))
        );
        let frames = peer.take_frames();
        assert_eq!(frames.len(), 1);
        let abort = StreamPacket::parse_ws(&frames[0]).unwrap();
        assert_eq!(abort.code, Code::ABORT);
        assert_eq!(abort.payload, b"wrong length field");
        assert!(peer.is_finished());
    }
}

#[test]
fn ws_attack_message_before_csm() {
    for frame in [
        vec![0x00, 0x01],             // GET before CSM
        vec![0x00, 0xe2],             // PING before CSM
        vec![0x00, 0x45, 0xff, b'x'], // 2.05 before CSM
    ] {
        let mut peer = default_ws();
        let _ = peer.take_frames();
        peer.receive(&frame);
        assert_eq!(
            peer.event(),
            Some(ConnectionEvent::Closed(
                "the first message must be CSM".into()
            ))
        );
        let frames = peer.take_frames();
        assert_eq!(frames.len(), 1);
        let abort = StreamPacket::parse_ws(&frames[0]).unwrap();
        assert_eq!(abort.code, Code::ABORT);
        assert!(peer.is_finished());
    }
}

#[test]
fn ws_attack_message_too_large() {
    let mut peer = default_ws();
    let csm = default_ws().take_frames().pop().unwrap();
    peer.receive(&csm);
    assert!(peer.event().is_none());
    let _ = peer.take_frames();

    let oversize = vec![0x00u8; Limits::default().max_message + 1];
    peer.receive(&oversize);
    assert!(!peer.wants_read());
    assert_eq!(
        peer.event(),
        Some(ConnectionEvent::Closed("message too large".into()))
    );
    let frames = peer.take_frames();
    assert_eq!(frames.len(), 1);
    let abort = StreamPacket::parse_ws(&frames[0]).unwrap();
    assert_eq!(abort.code, Code::ABORT);
    assert!(peer.is_finished());
}

#[test]
fn ws_attack_malformed_or_empty_frames() {
    let bad_frames: &[&[u8]] = &[
        b"",                                // empty WS binary frame
        &[0x00],                            // truncated before code
        &[0x04, 0x01, 1, 2],                // truncated token
        &[0x09, 0x01, 0, 0, 0, 0, 0, 0, 0], // reserved TKL = 9
        &[0x00, 0x01, 0xf0],                // option delta nibble = 15 without payload
        &[0x00, 0x01, 0xff],                // payload marker with empty payload
    ];
    for frame in bad_frames {
        let mut peer = default_ws();
        let csm = default_ws().take_frames().pop().unwrap();
        peer.receive(&csm);
        assert!(peer.event().is_none());
        let _ = peer.take_frames();

        peer.receive(frame);
        assert_eq!(
            peer.event(),
            Some(ConnectionEvent::Closed("invalid message".into()))
        );
        let out = peer.take_frames();
        assert_eq!(out.len(), 1);
        let abort = StreamPacket::parse_ws(&out[0]).unwrap();
        assert_eq!(abort.code, Code::ABORT);
        assert!(peer.is_finished());
    }
}

#[test]
fn ws_output_backpressure_stops_read() {
    let limits = Limits {
        max_output: 64,
        ..Limits::default()
    };
    let mut server = Connection::new_ws(Policy::default(), limits);
    let mut client = default_ws();
    handshake(&mut client, &mut server);

    // Fill server output beyond max_output using pings.
    for i in 0..8u8 {
        server.ping(&[i; 8]);
    }
    assert!(!server.is_finished());

    let _ = client.request(msg(Code::GET, vec![(N::URI_PATH, b"a".to_vec())], b""));
    for frame in client.take_frames() {
        server.receive(&frame);
    }
    assert!(!server.wants_read());
    assert!(server.event().is_none(), "paused until output drains");

    let drained = server.take_frames();
    assert!(!drained.is_empty());
    assert!(matches!(server.event(), Some(ConnectionEvent::Request(..))));
    assert!(server.wants_read());
}

#[test]
fn only_a_request_with_a_new_message_counts_as_progress() {
    let mut c = Connection::new_ws(Policy::default(), Limits::default());
    let get = |path| Message::new(Type::Confirmable, Code::GET, 0).option(N::URI_PATH, path);
    let first = c.request(get(b"a")).unwrap();
    assert_eq!(c.take_progress(), [first]);
    assert!(c.take_progress().is_empty());
    let second = c.request(get(b"b")).unwrap();
    assert_eq!(c.take_progress(), [second]);
}

/// The Block1 values that an upload of 5000 bytes uses. The settings of the server arrive after
/// the first message of the client.
fn block1_values(mut client: Connection) -> Vec<Vec<u8>> {
    let mut server = default_ws();
    client
        .request(Message::new(Type::Confirmable, Code::PUT, 0).payload(&[7; 5000]))
        .unwrap();
    let mut seen = Vec::new();
    for _ in 0..20 {
        for frame in client.take_frames() {
            let p = StreamPacket::parse_ws(&frame).unwrap();
            let all = p.options().flatten();
            seen.extend(
                all.filter(|o| o.number == N::BLOCK1)
                    .map(|o| o.value.to_vec()),
            );
            server.receive(&frame);
        }
        while let Some(event) = server.event() {
            if let ConnectionEvent::Request(ticket, request) = event {
                assert_eq!(request.payload, [7; 5000]);
                server.respond(ticket, &Response::new(Code::CHANGED));
            }
        }
        server.take_frames().iter().for_each(|f| client.receive(f));
        while let Some(event) = client.event() {
            if matches!(event, ConnectionEvent::Response(..)) {
                return seen;
            }
        }
    }
    panic!("no response");
}

/// libcoap does not follow a change from blocks of 1024 bytes to BERT in one upload.
#[test]
fn an_upload_keeps_the_kind_of_blocks_it_started_with() {
    let seen = block1_values(default_ws());
    assert_eq!(seen.len(), 5);
    assert!(seen.iter().all(|v| v.last().unwrap() & 7 == 6), "{seen:?}");
}

#[test]
fn a_limit_for_sent_messages_holds_when_the_peer_takes_more() {
    let (mut a, mut b) = (default_ws(), default_ws());
    a.set_max_send(1152);
    handshake(&mut a, &mut b);
    a.request(Message::new(Type::Confirmable, Code::PUT, 0).payload(&[7; 5000]))
        .unwrap();
    let frames = a.take_frames();
    assert!(frames.iter().all(|f| f.len() <= 1152));
}

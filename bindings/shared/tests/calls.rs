//! The TypeScript and Python packages test the modules in full. Here: what both rely on.

use coap_verified::cbor::Value;
use coap_verified_shared::{call, Handle};

fn list(items: Vec<Value>) -> Value {
    Value::Array(items)
}

fn int(n: i128) -> Value {
    Value::Int(n)
}

fn map(items: &[(&str, Value)]) -> Value {
    let pair = |(k, v): &(&str, Value)| ((*k).into(), v.clone());
    Value::Map(items.iter().map(pair).collect())
}

fn get<'a>(v: &'a Value, name: &str) -> &'a Value {
    let all = v.as_map().unwrap();
    &all.iter()
        .find(|(k, _)| k.as_text() == Some(name))
        .unwrap()
        .1
}

#[test]
fn records_go_out_and_come_back() {
    let record = map(&[("name", "t".into()), ("value", Value::Float(21.5))]);
    for format in [110, 112] {
        let bytes = call(
            "senml.write",
            list(vec![list(vec![record.clone()]), int(format)]),
        );
        let back = call("senml.parse", list(vec![bytes.unwrap(), int(format)])).unwrap();
        assert_eq!(back, list(vec![record.clone()]));
    }
}

#[test]
fn errors_name_the_response_code() {
    let bad = call("senml.parse", list(vec![b"{"[..].into(), int(110)])).unwrap_err();
    assert_eq!(bad.code, Some("4.00"));
    let format = call("senml.parse", list(vec![b"[]"[..].into(), int(0)])).unwrap_err();
    assert_eq!(format.code, Some("4.15"));
    // A fault of the program, not of a client.
    let own = call("senml.parse", list(vec!["text".into(), int(110)])).unwrap_err();
    assert_eq!(own.code, None);
}

#[test]
fn a_misspelled_setting_is_refused() {
    let settings = map(&[("audience", "lamp".into()), ("isuer", "as".into())]);
    let e = Handle::new("guard", list(vec![[1; 16][..].into(), settings]))
        .err()
        .unwrap();
    assert!(e.text.contains("isuer"), "{}", e.text);
    let e = Handle::new("proxy", list(vec![map(&[]), [1; 16][..].into()]))
        .err()
        .unwrap();
    assert!(e.text.contains("verify_addresses"), "{}", e.text);
}

#[test]
fn rights_keep_their_methods() {
    let given = map(&[("/lamp", list(vec!["GET".into(), "created:DELETE".into()]))]);
    let all = call("ace.only", list(vec![given.clone(), given.clone()])).unwrap();
    assert_eq!(all, given);
    for wrong in ["get", "created:", "GET "] {
        let given = map(&[("/lamp", list(vec![wrong.into()]))]);
        assert!(call("ace.only", list(vec![given.clone(), given])).is_err());
    }
}

#[test]
fn the_client_reports_what_to_send_and_when() {
    let mut client = Handle::new(
        "client",
        list(vec![[7; 8][..].into(), int(1000), list(vec![])]),
    )
    .unwrap();
    let message = map(&[
        ("code", int(1)),
        ("options", list(vec![])),
        ("payload", b""[..].into()),
    ]);
    let step = client.call("send", list(vec![message, int(0)])).unwrap();
    assert_eq!(get(&step, "send").as_array().unwrap().len(), 1);
    let at = get(&step, "at").as_int().unwrap();
    assert!((2000..=3000).contains(&at), "{at}");
    let step = client.call("poll", list(vec![int(at)])).unwrap();
    assert_eq!(
        get(&step, "send").as_array().unwrap().len(),
        1,
        "sent again"
    );
    let end = client.call("poll", list(vec![int(at + 1_000_000)]));
    assert!(end.is_ok());
}

#[test]
fn the_proxy_names_the_network_of_the_client() {
    let settings = map(&[("verify_addresses", Value::Bool(false))]);
    let mut proxy = Handle::new("proxy", list(vec![settings, [1; 16][..].into()])).unwrap();
    let mut from = |peer: &str| {
        // GET coap://a, as a Proxy-Uri.
        let bytes = [&[0x50, 1, 0, 1, 0xd8, 22][..], b"coap://a"].concat();
        let step = proxy.call("client", list(vec![int(0), peer.into(), bytes[..].into()]));
        let step = step.unwrap();
        let actions = get(&step, "actions").as_array().unwrap();
        get(&actions[0], "from").as_text().unwrap().to_owned()
    };
    assert_eq!(from("1 192.0.2.1"), "192.0.2.1");
    assert_eq!(from("2 ::ffff:192.0.2.1"), "192.0.2.1");
    assert_eq!(from("1 2001:db8::1"), "2001:db8::");
    assert_eq!(from("1 2001:db8::ffff:0:0:1"), "2001:db8::");
    assert_eq!(from("1 2001:db8:0:1::1"), "2001:db8:0:1::");
    assert_eq!(from("1 fe80::1%en0"), "fe80::");
}

#[test]
fn unknown_names_and_missing_arguments_do_not_panic() {
    assert!(call("no.such", list(vec![])).is_err());
    assert!(call("cbor.decode", Value::Null).is_err());
    let names = [
        "cbor.decode",
        "cbor.encode",
        "senml.parse",
        "senml.write",
        "senml.fetch",
        "senml.patch",
        "senml.write_fetch",
        "senml.write_patch",
        "multipart.parse",
        "multipart.write",
        "problem.parse",
        "problem.write",
        "dns.query",
        "dns.question",
        "dns.request",
        "dns.response",
        "dns.answer",
        "ace.issue",
        "ace.read",
        "ace.hash",
        "ace.write_revoked",
        "ace.read_revoked",
        "ace.parse_request",
        "ace.write_request",
        "ace.refusal",
        "ace.grant",
        "ace.only",
        "uri.options",
        "uri.parse",
        "uri.internal",
    ];
    let odd = [
        Value::Null,
        int(-1),
        "x".into(),
        b"\xff"[..].into(),
        list(vec![]),
        map(&[]),
    ];
    for name in names {
        for a in &odd {
            for b in &odd {
                for c in &odd {
                    let _ = call(name, list(vec![a.clone(), b.clone(), c.clone()]));
                }
            }
        }
    }
}

#[test]
fn paths_are_checked_before_they_are_sent() {
    let ok = call("uri.options", list(vec!["/a/b?c=1".into()])).unwrap();
    let numbers: Vec<_> = ok
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o.as_array().unwrap()[0].clone())
        .collect();
    assert_eq!(numbers, [int(11), int(11), int(15)]);
    assert!(call("uri.options", list(vec!["a".into()])).is_err());
    assert!(call("uri.options", list(vec!["/%2e%2e/a".into()])).is_err());
    let inside = |ip: &str| call("uri.internal", list(vec![ip.into()])).unwrap();
    assert_eq!(inside("::ffff:127.0.0.1"), Value::Bool(true));
    assert_eq!(inside("8.8.8.8"), Value::Bool(false));
}

#[test]
fn connection_handles_ws_and_tcp() {
    let mut client = Handle::new("connection.ws", list(vec![Value::Null])).unwrap();
    let mut server = Handle::new(
        "connection.ws",
        list(vec![map(&[("max_observers", int(4))])]),
    )
    .unwrap();
    let c_init = client.call("poll", list(vec![])).unwrap();
    let s_init = server.call("poll", list(vec![])).unwrap();
    assert_eq!(get(&c_init, "send").as_array().unwrap().len(), 1);
    assert_eq!(get(&s_init, "send").as_array().unwrap().len(), 1);

    let csm_to_server = get(&c_init, "send").as_array().unwrap()[0].clone();
    let csm_to_client = get(&s_init, "send").as_array().unwrap()[0].clone();
    let _ = server.call("receive", list(vec![csm_to_server])).unwrap();
    let _ = client.call("receive", list(vec![csm_to_client])).unwrap();

    let message = map(&[
        ("code", int(1)),
        (
            "options",
            list(vec![list(vec![int(11), b"ping"[..].into()])]),
        ),
        ("payload", b""[..].into()),
    ]);
    let req_step = client.call("request", list(vec![message])).unwrap();
    let req_id = get(&req_step, "id").as_int().unwrap();
    let req_frame = get(&req_step, "send").as_array().unwrap()[0].clone();
    assert_eq!(req_frame.as_bytes().unwrap()[0] >> 4, 0);

    let srv_step = server.call("receive", list(vec![req_frame])).unwrap();
    let events = get(&srv_step, "events").as_array().unwrap();
    assert_eq!(events.len(), 1);
    let ticket = get(&events[0], "id").clone();

    let response = map(&[
        ("code", int(69)),
        ("options", list(vec![])),
        ("payload", b"pong"[..].into()),
    ]);
    let res_step = server
        .call("respond", list(vec![ticket, response]))
        .unwrap();
    assert_eq!(get(&res_step, "accepted"), &Value::Bool(true));
    let res_frame = get(&res_step, "send").as_array().unwrap()[0].clone();

    let cli_step = client.call("receive", list(vec![res_frame])).unwrap();
    let cli_events = get(&cli_step, "events").as_array().unwrap();
    assert_eq!(cli_events.len(), 1);
    assert_eq!(get(&cli_events[0], "kind").as_text(), Some("response"));
    assert_eq!(get(&cli_events[0], "id").as_int(), Some(req_id));
    assert_eq!(
        get(get(&cli_events[0], "response"), "payload").as_bytes(),
        Some(&b"pong"[..])
    );

    // TCP mode also works through shared handle.
    let mut tcp = Handle::new("connection.tcp", list(vec![Value::Null])).unwrap();
    let tcp_init = tcp.call("poll", list(vec![])).unwrap();
    assert_eq!(get(&tcp_init, "send").as_array().unwrap().len(), 1);
}

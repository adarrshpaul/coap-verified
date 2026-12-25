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

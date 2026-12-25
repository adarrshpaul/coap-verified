//! Any bytes as CBOR, SenML, multipart, problem details, DNS and access tokens. What the library reads, it
//! must write in a form that it reads again with the same meaning.
#![no_main]
use coap_verified::ace::{Grant, Rights, TokenKey, TokenRequest};
use coap_verified::cbor::Value;
use coap_verified::senml::{self, Format};
use coap_verified::server::Response;
use coap_verified::{dns, multipart, problem::Problem};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((kind, data)) = data.split_first() else {
        return;
    };
    if let Ok(value) = Value::parse(data) {
        let short = value.to_vec();
        // Only the length of a list with 256 items or more needs more space than an open list.
        assert!(short.len() <= data.len() + data.len() / 256);
        assert_eq!(Value::parse(&short).unwrap().to_vec(), short);
    }
    if let Ok(parts) = multipart::parse(data) {
        assert_eq!(multipart::parse(&multipart::write(&parts)), Ok(parts));
    }
    if let Ok(problem) = Problem::parse(data) {
        if problem != Problem::default() {
            let again = Problem::parse(&problem.to_vec()).unwrap();
            assert_eq!(again.to_vec(), problem.to_vec());
        }
    }
    let format = if kind & 1 == 0 {
        Format::Json
    } else {
        Format::Cbor
    };
    let records = senml::parse(data, format);
    if let Ok(records) = &records {
        for format in [Format::Json, Format::Cbor] {
            // JSON cannot carry each unknown field from CBOR.
            if let Ok(bytes) = senml::write(records, format) {
                let again = senml::parse(&bytes, format).unwrap();
                assert_eq!(again.len(), records.len());
                assert_eq!(senml::write(&again, format).unwrap(), bytes);
            }
        }
    }
    if let Ok(wanted) = senml::parse_fetch(data, format) {
        let bytes = senml::write_fetch(&wanted, format).unwrap();
        assert_eq!(senml::parse_fetch(&bytes, format), Ok(wanted));
    }
    if let Ok(changes) = senml::parse_patch(data, format) {
        let mut target = records.unwrap_or_default();
        let before = target.clone();
        if senml::patch(&mut target, &changes).is_err() {
            assert_eq!(target.len(), before.len());
        }
    }
    dns_message(data);
    if let Some(rights) = Rights::parse(data) {
        assert_eq!(
            Rights::parse(&rights.to_vec()).unwrap().to_vec(),
            rights.to_vec()
        );
    }
    if let Some(request) = TokenRequest::parse(data) {
        assert!(TokenRequest::parse(&request.to_vec()).is_some());
    }
    let _ = Grant::parse(data);
    // Nobody can write a token without the key.
    assert!(TokenKey::new(&[7; 16]).read(data).is_err());
});

/// The data as an answer of a DNS server, to its own question and to another one.
fn dns_message(data: &[u8]) {
    let other = dns::query("example.org", dns::A).unwrap();
    for query in [data, &other] {
        let r = dns::response(query, data);
        if let Some(answer) = dns::answer(query, &r) {
            assert_eq!(answer[..2], query[..2]);
            // The lifetimes can only become shorter.
            let again = dns::response(query, &answer);
            assert_eq!(dns::answer(query, &again), Some(answer));
        }
        let _ = dns::answer(query, &Response::content(dns::DNS_MESSAGE, data));
    }
}

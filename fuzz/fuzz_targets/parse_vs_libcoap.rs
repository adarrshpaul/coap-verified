//! Gives the same bytes to our parser and to libcoap, and compares each field.
#![no_main]
use coap_verified::{CoapError, Message, OptionNumber};
use libfuzzer_sys::fuzz_target;

extern "C" {
    fn oracle_parse(data: *const u8, len: usize, out: *mut u8) -> usize;
}

/// The form that `oracle/libcoap.c` writes.
fn flat(m: &Message) -> Vec<u8> {
    let mut v = vec![m.msg_type as u8, m.code.to_u8()];
    v.extend(m.message_id.0.to_be_bytes());
    v.extend((m.token.len() as u32).to_be_bytes());
    v.extend(&m.token);
    for (number, value) in &m.options {
        v.push(1);
        v.extend(number.to_be_bytes());
        v.extend((value.len() as u32).to_be_bytes());
        v.extend(value);
    }
    v.push(0);
    v.extend((m.payload.len() as u32).to_be_bytes());
    v.extend(&m.payload);
    v
}

/// Known differences:
/// - libcoap refuses a known option with a wrong length in the parser. We do it one layer
///   higher, where an elective option is ignored and a critical one gives 4.02
///   (RFC 7252 section 5.4.3).
/// - libcoap refuses an empty Uri-Query. RFC 7252 table 4 permits 0 to 255 bytes.
/// - Signalling codes (7.xx) have their own option numbers and are not for UDP. libcoap checks
///   these options in the parser.
/// - libcoap 4.3.5b does not know option 65535, which is for experiments.
fn libcoap_refuses((number, value): &(u16, Vec<u8>)) -> bool {
    let range = OptionNumber::length_range(*number);
    let empty_query = *number == OptionNumber::URI_QUERY && value.is_empty();
    *number == 65535
        || empty_query
        || range.is_some_and(|(min, max)| !(min..=max).contains(&value.len()))
}

fuzz_target!(|data: &[u8]| {
    // Each input byte can become an option of 7 bytes.
    let mut out = vec![0; data.len() * 8 + 64];
    let n = unsafe { oracle_parse(data.as_ptr(), data.len(), out.as_mut_ptr()) };
    out.truncate(n);
    match Message::parse(data) {
        Ok(m) if n == 0 => assert!(
            m.code.class == 7 || m.options.iter().any(libcoap_refuses),
            "only libcoap: {m:?}"
        ),
        Ok(m) => assert_eq!(flat(&m), out),
        // libcoap 4.3.5b adds in 16 bits, so option 65536 becomes option 0.
        Err(CoapError::OptionNumberOverflow) => {}
        Err(e) => assert!(n == 0, "only we refuse it: {e:?}"),
    }
});

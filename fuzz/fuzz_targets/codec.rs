//! Datagram and stream codecs: no panic, and accepted input survives a second trip.
#![no_main]
use coap_verified::route::routing_key;
use coap_verified::{Message, StreamPacket};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = Message::parse(data) {
        // The encoder refuses codes of the reserved classes. The parser must show them.
        if let Ok(bytes) = m.to_vec() {
            assert_eq!(Message::parse(&bytes).unwrap(), m);
            assert!(
                bytes.len() <= data.len(),
                "the encoder uses the shortest form"
            );
        }
    }
    let _ = routing_key(data, data.len() % 20);
    let _ = StreamPacket::parse_ws(data);
    if let Ok(Some((_, used))) = StreamPacket::parse_tcp(data, 1 << 16) {
        assert!(used <= data.len());
        // A shorter piece of the same stream is incomplete, never a different message.
        assert_eq!(
            StreamPacket::parse_tcp(&data[..used - 1], 1 << 16),
            Ok(None)
        );
    }
});

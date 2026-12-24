//! `vectors/coap-udp.csv`, which other CoAP libraries can use too.

use coap_verified::CoapPacket;

#[test]
fn shared_vectors() {
    let mut count = 0;
    let mut wrong = Vec::new();
    for line in include_str!("../vectors/coap-udp.csv").lines().skip(1) {
        let mut fields = line.splitn(4, ',');
        let (hex, result) = (fields.next().unwrap(), fields.next().unwrap());
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert!(["ok", "error"].contains(&result), "{line}");
        if CoapPacket::parse(&bytes).is_ok() != (result == "ok") {
            wrong.push(line);
        }
        count += 1;
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    assert!(count >= 20);
}

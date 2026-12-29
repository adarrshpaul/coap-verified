//! CBOR, SenML, multipart and problem details, with the examples of their RFCs.
#![cfg(feature = "alloc")]

use coap_verified::cbor::{CborError, Value, MAX_DEPTH};
use coap_verified::content_format::PROBLEM_DETAILS;
use coap_verified::multipart::{self, Part};
use coap_verified::problem::{Problem, Text};
use coap_verified::senml::{self, Change, Format, Reading, Record, Selector, SenmlError};
use coap_verified::{Code, OptionNumber as N};
use proptest::prelude::*;

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    let pair = |p: &[u8]| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap();
    digits.chunks(2).map(pair).collect()
}

/// RFC 8949 appendix A. These have only one shortest form, so the writer must give them back.
#[test]
fn cbor_examples_of_the_standard() {
    let int = Value::Int;
    let list = |n: std::ops::RangeInclusive<i128>| Value::Array(n.map(Value::Int).collect());
    for (bytes, value) in [
        ("00", int(0)),
        ("17", int(23)),
        ("1818", int(24)),
        ("1864", int(100)),
        ("1903e8", int(1000)),
        ("1a000f4240", int(1_000_000)),
        ("1b000000e8d4a51000", int(1_000_000_000_000)),
        ("1bffffffffffffffff", int(18_446_744_073_709_551_615)),
        ("3bffffffffffffffff", int(-18_446_744_073_709_551_616)),
        ("20", int(-1)),
        ("3903e7", int(-1000)),
        ("f90000", Value::Float(0.0)),
        ("f98000", Value::Float(-0.0)),
        ("f93c00", Value::Float(1.0)),
        ("fb3ff199999999999a", Value::Float(1.1)),
        ("f93e00", Value::Float(1.5)),
        ("f97bff", Value::Float(65504.0)),
        ("fa47c35000", Value::Float(100_000.0)),
        ("fa7f7fffff", Value::Float(f64::from(f32::MAX))),
        ("fb7e37e43c8800759c", Value::Float(1.0e300)),
        ("f90001", Value::Float(5.960464477539063e-8)),
        ("f90400", Value::Float(0.00006103515625)),
        ("f9c400", Value::Float(-4.0)),
        ("fbc010666666666666", Value::Float(-4.1)),
        ("f97c00", Value::Float(f64::INFINITY)),
        ("f9fc00", Value::Float(f64::NEG_INFINITY)),
        ("f4", Value::Bool(false)),
        ("f5", Value::Bool(true)),
        ("f6", Value::Null),
        ("f7", Value::Simple(23)),
        ("f0", Value::Simple(16)),
        ("f8ff", Value::Simple(255)),
        ("c11a514b67b0", Value::Tag(1, int(1_363_896_240).into())),
        ("4401020304", Value::Bytes(vec![1, 2, 3, 4])),
        ("60", "".into()),
        ("62225c", "\"\\".into()),
        ("64f0908591", "\u{10151}".into()),
        ("80", Value::Array(vec![])),
        ("83010203", list(1..=3)),
        (
            "98190102030405060708090a0b0c0d0e0f101112131415161718181819",
            list(1..=25),
        ),
        (
            "a201020304",
            Value::Map(vec![(int(1), int(2)), (int(3), int(4))]),
        ),
    ] {
        let bytes = hex(bytes);
        assert_eq!(Value::parse(&bytes), Ok(value.clone()), "{bytes:02x?}");
        assert_eq!(value.to_vec(), bytes, "{value:?}");
    }
    let nan = Value::parse(&hex("fb7ff8000000000000")).unwrap();
    assert!(nan.as_f64().unwrap().is_nan());
    assert_eq!(nan.to_vec(), hex("f97e00"));
}

#[test]
fn cbor_with_an_unknown_length() {
    for (long, short) in [
        ("5f42010243030405ff", "450102030405"),
        ("7f657374726561646d696e67ff", "6973747265616d696e67"),
        ("9fff", "80"),
        ("9f018202039f0405ffff", "8301820203820405"),
        ("bf61610161629f0203ffff", "a26161016162820203"),
        // Numbers in more bytes than necessary.
        ("1b0000000000000001", "01"),
        ("fa3fc00000", "f93e00"),
    ] {
        assert_eq!(
            Value::parse(&hex(long)).unwrap().to_vec(),
            hex(short),
            "{long}"
        );
    }
}

#[test]
fn cbor_that_is_wrong() {
    use CborError::*;
    let deep = |n: usize| [vec![0x81; n], vec![0]].concat();
    assert!(Value::parse(&deep(MAX_DEPTH)).is_ok());
    assert_eq!(Value::parse(&deep(MAX_DEPTH + 1)), Err(TooDeep));
    // Ten thousand levels must not use the stack.
    assert_eq!(Value::parse(&deep(10_000)), Err(TooDeep));
    assert_eq!(Value::parse(&[0xc1; 10_000]), Err(TooDeep));
    for (bytes, error) in [
        ("", UnexpectedEnd),
        ("18", UnexpectedEnd),
        ("4201", UnexpectedEnd),
        ("8201", UnexpectedEnd),
        ("a101", UnexpectedEnd),
        // The length says 2^64 - 1. That must not reserve memory.
        ("9bffffffffffffffff", UnexpectedEnd),
        ("5bffffffffffffffff", UnexpectedEnd),
        ("9f01", UnexpectedEnd),
        ("1c", Invalid),
        ("1f", Invalid),
        ("df00", Invalid),
        ("ff", Invalid),
        ("81ff", Invalid),
        ("bf01ff", Invalid),
        ("f818", Invalid),
        ("f81f", Invalid),
        ("5f6161ff", Invalid),
        ("5f5f4101ffff", Invalid),
        ("61ff", Utf8),
        // The two halves of one letter in two parts.
        ("7f61c361bcff", Utf8),
        ("a201000100", DuplicateKey),
        // 1 in two forms is one key.
        ("a20100180100", DuplicateKey),
        ("0000", TrailingBytes),
    ] {
        assert_eq!(Value::parse(&hex(bytes)), Err(error), "{bytes}");
    }
    assert_eq!(Value::parse_first(&[1, 2]), Ok((Value::Int(1), &[2][..])));
}

fn name(text: &str) -> Record {
    Record {
        name: text.into(),
        ..Record::default()
    }
}

/// RFC 8428 section 5.1.2 and the bytes of section 6.
#[test]
fn senml_example_in_json_and_cbor() {
    let text = br#"[
     {"bn":"urn:dev:ow:10e2073a0108006:","bt":1.276020076001e+09,
      "bu":"A","bver":5,
      "n":"voltage","u":"V","v":120.1},
     {"n":"current","t":-5,"v":1.2},
     {"n":"current","t":-4,"v":1.3},
     {"n":"current","t":-3,"v":1.4},
     {"n":"current","t":-2,"v":1.5},
     {"n":"current","t":-1,"v":1.6},
     {"n":"current","v":1.7}
   ]"#;
    let bytes = hex("87 a7 21 78 1b 75 72 6e 3a 64 65 76 3a 6f 77 3a
        31 30 65 32 30 37 33 61 30 31 30 38 30 30 36 3a
        22 fb 41 d3 03 a1 5b 00 10 62 23 61 41 20 05 00
        67 76 6f 6c 74 61 67 65 01 61 56 02 fb 40 5e 06
        66 66 66 66 66 a3 00 67 63 75 72 72 65 6e 74 06
        24 02 fb 3f f3 33 33 33 33 33 33 a3 00 67 63 75
        72 72 65 6e 74 06 23 02 fb 3f f4 cc cc cc cc cc
        cd a3 00 67 63 75 72 72 65 6e 74 06 22 02 fb 3f
        f6 66 66 66 66 66 66 a3 00 67 63 75 72 72 65 6e
        74 06 21 02 f9 3e 00 a3 00 67 63 75 72 72 65 6e
        74 06 20 02 fb 3f f9 99 99 99 99 99 9a a3 00 67
        63 75 72 72 65 6e 74 06 00 02 fb 3f fb 33 33 33
        33 33 33");
    let records = senml::parse(text, Format::Json).unwrap();
    assert_eq!(records, senml::parse(&bytes, Format::Cbor).unwrap());
    assert_eq!(records.len(), 7);
    let volt = &records[0];
    assert_eq!(volt.name, "urn:dev:ow:10e2073a0108006:voltage");
    assert_eq!(
        (volt.unit.as_deref(), volt.time),
        (Some("V"), Some(1.276020076001e9))
    );
    assert_eq!(records[1].unit.as_deref(), Some("A"));
    assert_eq!(records[1].time, Some(1.276020071001e9));
    assert_eq!(records[6].value, Some(Reading::Number(1.7)));
    for format in [Format::Json, Format::Cbor] {
        let written = senml::write(&records, format).unwrap();
        assert_eq!(senml::parse(&written, format).unwrap(), records);
    }
}

#[test]
fn senml_values() {
    let text = br#"[{"bn":"d","bv":20,"bs":100,"v":0.5,"s":2},{"vd":"aGkgCg","ut":60},
        {"vs":"\u00fc\ud83d\ude00\n"},{"bv":-1.5}, {"n":"x","custom":[1,null]}]"#;
    let r = senml::parse(text, Format::Json).unwrap();
    assert_eq!(
        (r[0].value.clone(), r[0].sum),
        (Some(Reading::Number(20.5)), Some(102.0))
    );
    assert_eq!(r[1].value, Some(Reading::Data(b"hi \n".to_vec())));
    assert_eq!(r[1].update_time, Some(60.0));
    assert_eq!(r[2].value, Some(Reading::Text("ü😀\n".into())));
    assert_eq!(r[3].value, Some(Reading::Number(-1.5)));
    assert_eq!(r[4].more[0].0, "custom");
    // Decimal fractions: 273.15 is 4([-2, 27315]).
    let fraction = hex("81 a2 00 6164 02 c4 82 21 19 6ab3");
    let r = senml::parse(&fraction, Format::Cbor).unwrap();
    assert_eq!(r[0].value, Some(Reading::Number(273.15)));
}

/// JSON keeps each integer that CBOR can write. Found by the `formats` fuzzer.
#[test]
fn senml_keeps_large_integers() {
    let parse = |n: i128| {
        let text = format!(r#"[{{"n":"a","v":1,"x":{n}}}]"#);
        let records = senml::parse(text.as_bytes(), Format::Json).unwrap();
        (text, records)
    };
    let (min, max) = (-(1 << 64), (1 << 64) - 1);
    for n in [min, i128::from(i64::MIN) - 1, 1 << 63, max] {
        let (text, records) = parse(n);
        assert_eq!(records[0].more[0].1, Value::Int(n));
        for format in [Format::Json, Format::Cbor] {
            let written = senml::write(&records, format).unwrap();
            assert_eq!(senml::parse(&written, format).unwrap(), records);
        }
        assert_eq!(
            senml::write(&records, Format::Json).unwrap(),
            text.as_bytes()
        );
    }
    // CBOR has no integer for these.
    for n in [min - 1, max + 1] {
        assert_eq!(parse(n).1[0].more[0].1, Value::Float(n as f64));
    }
}

/// `-0` was read as 0, so a record changed when it was written a second time. Found by the `formats` fuzzer.
/// The library keeps fields that it does not know as they are. A `v` of `-0` becomes 0 with the base value.
#[test]
fn senml_keeps_a_minus_zero_in_a_field_that_it_does_not_know() {
    let text = br#"[{"n":"a","v":1,"x":[-0,0]}]"#;
    let records = senml::parse(text, Format::Json).unwrap();
    assert_eq!(senml::write(&records, Format::Json).unwrap(), text);
}

#[test]
fn senml_that_is_wrong() {
    use SenmlError::*;
    for (text, error) in [
        ("", Syntax),
        ("{}", Syntax),
        ("[1]", Syntax),
        (r#"[{"n":"a","v":1}] x"#, Syntax),
        (r#"[{"n":"a","v":1,"v":2}]"#, Syntax),
        (r#"[{"n":"a","v":01}]"#, Syntax),
        (r#"[{"n":"a","v":1.}]"#, Syntax),
        (r#"[{"n":"a","v":1e999}]"#, Syntax),
        (r#"[{"n":"a","vs":"\ud800"}]"#, Syntax),
        ("[{\"n\":\"a\",\"vs\":\"\n\"}]", Syntax),
        (r#"[{"n":"a","v":"1"}]"#, Field),
        (r#"[{"n":"a","vb":1}]"#, Field),
        (r#"[{"n":"a","vd":"a"}]"#, Field),
        // Unused bits that are not zero.
        (r#"[{"n":"a","vd":"aGl"}]"#, Field),
        (r#"[{"bn":"a","bv":1.7e308,"v":1.7e308}]"#, Field),
        (r#"[{"v":1}]"#, Name),
        (r#"[{"n":"-a","v":1}]"#, Name),
        (r#"[{"n":"a b","v":1}]"#, Name),
        (r#"[{"n":"ä","v":1}]"#, Name),
        (r#"[{"n":"a"}]"#, Value),
        (r#"[{"n":"a","v":1,"vb":true}]"#, Value),
        (r#"[{"n":"a","v":null}]"#, Value),
        (r#"[{"n":"a","v":1,"bver":11}]"#, Version),
        (r#"[{"n":"a","v":1,"bver":0}]"#, Version),
        (r#"[{"n":"a","v":1},{"n":"a","v":1,"bver":9}]"#, Version),
        (r#"[{"n":"a","v":1,"new_":1}]"#, MustUnderstand),
    ] {
        assert_eq!(
            senml::parse(text.as_bytes(), Format::Json),
            Err(error),
            "{text}"
        );
    }
    // The name of a field as text in CBOR, next to its number.
    let both = hex("81 a3 00 6161 02 01 6176 02");
    assert_eq!(senml::parse(&both, Format::Cbor), Err(Field));
    let nan = hex("81 a2 00 6161 02 f97e00");
    assert_eq!(senml::parse(&nan, Format::Cbor), Err(Field));
}

const LIGHT: &[u8] = br#"[{"bn":"2001:db8::2/3311/0/","n":"5850","vb":true},{"n":"5851","v":42},{"n":"5750","vs":"Ceiling light"}]"#;

/// The examples of RFC 8790 sections 3.1 and 3.2.
#[test]
fn senml_fetch_and_patch() {
    let json = Format::Json;
    let light = senml::parse(LIGHT, json).unwrap();
    let two = br#"[{"bn":"2001:db8::2/3311/0/","n":"5850"},{"n":"5851"}]"#;
    let wanted = senml::parse_fetch(two, json).unwrap();
    assert_eq!(senml::fetch(&light, &wanted), light[..2]);
    // Two selectors for one record.
    let twice = [wanted.clone(), wanted].concat();
    assert_eq!(senml::fetch(&light, &twice).len(), 2);
    let other = [Selector {
        name: "x".into(),
        ..Selector::default()
    }];
    assert_eq!(
        senml::write(&senml::fetch(&light, &other), json).unwrap(),
        b"[]"
    );

    let apply = |target: &[Record], text: &[u8]| {
        let mut new = target.to_vec();
        let changes = senml::parse_patch(text, json)?;
        senml::patch(&mut new, &changes).map(|()| new)
    };
    let set = br#"[{"bn":"2001:db8::2/3311/0/","n":"5850","vb":false},{"n":"5851","v":10}]"#;
    let new = apply(&light, set).unwrap();
    assert_eq!(new[0].value, Some(Reading::Bool(false)));
    assert_eq!(new[1].value, Some(Reading::Number(10.0)));
    assert_eq!(new[2], light[2]);
    // A PATCH has the same result the second time.
    assert_eq!(apply(&new, set).unwrap(), new);
    let remove = br#"[{"bn":"2001:db8::2/3311/0/","n":"5850","v":null},{"n":"5851","v":null}]"#;
    assert_eq!(apply(&light, remove).unwrap(), light[2..]);
    // To remove what is not there is not an error, and adds nothing.
    assert_eq!(apply(&light[2..], remove).unwrap(), light[2..]);
    let add = br#"[{"n":"new","v":1,"field_":2}]"#;
    let added = apply(&light, add).unwrap();
    assert_eq!((added.len(), added[3].more.len()), (4, 1));
}

#[test]
fn senml_fetch_by_time_and_unit() {
    let json = Format::Json;
    let text = br#"[{"bn":"a","u":"m","v":1},{"u":"m","t":5,"v":2},{"u":"s","t":5,"v":3}]"#;
    let records = senml::parse(text, json).unwrap();
    let count = |t: &str| {
        let wanted = senml::parse_fetch(t.as_bytes(), json).unwrap();
        senml::fetch(&records, &wanted).len()
    };
    assert_eq!(count(r#"[{"n":"a"}]"#), 3);
    assert_eq!(count(r#"[{"n":"a","t":0}]"#), 1);
    assert_eq!(count(r#"[{"n":"a","bt":4,"t":1}]"#), 2);
    assert_eq!(count(r#"[{"n":"a","t":5,"u":"s"}]"#), 1);
    assert_eq!(count(r#"[{"n":"a","bu":"kg"}]"#), 0);
    for wrong in [
        "[]",
        r#"[{"n":"a","v":1}]"#,
        r#"[{"n":"a","ut":1}]"#,
        r#"[{"n":"a","x":1}]"#,
    ] {
        assert_eq!(
            senml::parse_fetch(wrong.as_bytes(), json),
            Err(SenmlError::Fetch)
        );
    }
    // One change for three records, after a change that is possible: nothing changes.
    let mut new = records.clone();
    let changes = senml::parse_patch(br#"[{"n":"b","v":1},{"n":"a","v":9}]"#, json).unwrap();
    assert_eq!(senml::patch(&mut new, &changes), Err(SenmlError::Ambiguous));
    assert_eq!(new, records);
    assert_eq!(
        senml::parse_patch(br#"[{"n":"a"}]"#, json),
        Err(SenmlError::Value)
    );
}

#[test]
fn senml_does_not_write_what_it_cannot_read() {
    let good = Record {
        value: Some(Reading::Number(1.0)),
        ..name("a")
    };
    let nan = Record {
        value: Some(Reading::Number(f64::NAN)),
        ..name("a")
    };
    let bytes_in_json = Record {
        more: vec![("x".into(), Value::Bytes(vec![1]))],
        ..good.clone()
    };
    assert_eq!(senml::write(&[nan], Format::Cbor), Err(SenmlError::Field));
    assert_eq!(
        senml::write(&[name("ä")], Format::Json),
        Err(SenmlError::Name)
    );
    assert_eq!(
        senml::write(std::slice::from_ref(&bytes_in_json), Format::Json),
        Err(SenmlError::Field)
    );
    assert!(senml::write(&[bytes_in_json], Format::Cbor).is_ok());
    assert_eq!(
        senml::write_fetch(&[], Format::Json),
        Err(SenmlError::Fetch)
    );
}

#[test]
fn multipart_content() {
    let parts = vec![
        Part {
            format: 42,
            body: Some(vec![1, 2]),
        },
        Part {
            format: 0,
            body: None,
        },
    ];
    let bytes = hex("84 182a 420102 00 f6");
    assert_eq!(multipart::write(&parts), bytes);
    assert_eq!(multipart::parse(&bytes), Ok(parts));
    assert_eq!(multipart::parse(&[0x80]), Ok(vec![]));
    for wrong in [
        "8100",
        "820000",
        "82 1a00010000 40",
        "8220 40",
        "a0",
        "80 00",
        "83 0040 00",
    ] {
        assert!(multipart::parse(&hex(wrong)).is_err(), "{wrong}");
    }
}

#[test]
fn problem_details() {
    let problem = Problem {
        title: Some(Text {
            text: "שלום".into(),
            language: Some("he".into()),
            right_to_left: Some(true),
        }),
        detail: Some("d".into()),
        instance: Some("coap://host/1".into()),
        response_code: Some(Code::BAD_OPTION),
        base_uri: Some("coap://host/".into()),
        base_language: Some("pt-BR".into()),
        base_right_to_left: Some(false),
        unprocessed_options: vec![9, 65003],
        more: vec![(
            Value::Int(7807),
            Value::Map(vec![(Value::Int(1), Value::Int(500))]),
        )],
    };
    let response = problem.response(Code::BAD_REQUEST);
    assert_eq!(Problem::parse(&response.payload), Ok(problem.clone()));
    let format = response
        .options
        .iter()
        .find(|(n, _)| *n == N::CONTENT_FORMAT);
    assert_eq!(format.unwrap().1, PROBLEM_DETAILS.to_be_bytes());
    // Tag 38 as in RFC 9290 appendix A.3, in a map with the title.
    let hebrew = hex("a1 20 d826 83 62 6865 68 d7a9d79cd795d79d f5");
    assert_eq!(Problem::parse(&hebrew).unwrap().title, problem.title);
    // One option is a number, more are a list.
    assert_eq!(
        Problem::parse(&hex("a1 27 09"))
            .unwrap()
            .unprocessed_options,
        [9]
    );
    // An unknown entry is not an error.
    assert_eq!(Problem::parse(&hex("a1 28 01")).unwrap().more.len(), 1);
    for wrong in [
        "a0",
        "80",
        "a1 20 01",
        "a1 23 190100",
        "a1 27 8109",
        "a1 27 80",
        "a1 27 20",
        "a1 25 63 652d2d",
        "a1 25 60",
        "a1 20 d826 81 62 656e",
        "a1 20 d827 82 62 656e 60",
        "a1 20 d826 84 62 656e 60 f5 f5",
        "a1 26 01",
    ] {
        assert!(Problem::parse(&hex(wrong)).is_err(), "{wrong}");
    }
    let empty = Problem::default().response(Code::NOT_FOUND);
    assert!(empty.payload.is_empty() && empty.options.is_empty());
}

fn any_value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        any::<i64>().prop_map(|n| Value::Int(n.into())),
        any::<u64>().prop_map(|n| Value::Int(n.into())),
        any::<Vec<u8>>().prop_map(Value::Bytes),
        ".{0,20}".prop_map(Value::Text),
        any::<bool>().prop_map(Value::Bool),
        Just(Value::Null),
        any::<f64>().prop_map(Value::Float),
        any::<f32>().prop_map(|x| Value::Float(x.into())),
        any::<i16>().prop_map(|n| Value::Float(f64::from(n) / 16.0)),
        prop_oneof![0u8..20, 32u8..].prop_map(Value::Simple),
    ];
    leaf.prop_recursive(5, 60, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            prop::collection::btree_map(any::<i32>(), inner.clone(), 0..6).prop_map(|m| {
                Value::Map(
                    m.into_iter()
                        .map(|(k, v)| (Value::Int(k.into()), v))
                        .collect(),
                )
            }),
            (any::<u64>(), inner).prop_map(|(n, v)| Value::Tag(n, v.into())),
        ]
    })
}

fn any_record() -> impl Strategy<Value = Record> {
    let real = || prop::num::f64::NORMAL | prop::num::f64::ZERO | prop::num::f64::SUBNORMAL;
    let reading = prop_oneof![
        real().prop_map(Reading::Number),
        any::<i32>().prop_map(|n| Reading::Number(n.into())),
        any::<String>().prop_map(Reading::Text),
        any::<bool>().prop_map(Reading::Bool),
        any::<Vec<u8>>().prop_map(Reading::Data),
    ];
    let option = || prop::option::of(real());
    (
        "[a-z0-9][a-z0-9:./_-]{0,12}",
        prop::option::of("[A-Za-z%/]{1,5}"),
        reading,
        option(),
        option(),
        option(),
    )
        .prop_map(|(name, unit, value, sum, time, update_time)| Record {
            name,
            unit,
            value: Some(value),
            sum,
            time,
            update_time,
            more: vec![],
        })
}

proptest! {
    #[test]
    fn cbor_round_trip(value in any_value()) {
        let bytes = value.to_vec();
        // Not the values: NaN is not equal to NaN.
        prop_assert_eq!(Value::parse(&bytes).unwrap().to_vec(), bytes);
    }

    #[test]
    fn cbor_reads_any_bytes(bytes: Vec<u8>) {
        if let Ok(value) = Value::parse(&bytes) {
            let short = value.to_vec();
            prop_assert!(short.len() <= bytes.len());
            prop_assert_eq!(Value::parse(&short).unwrap().to_vec(), short);
        }
    }

    #[test]
    fn senml_round_trip(records in prop::collection::vec(any_record(), 0..6)) {
        for format in [Format::Json, Format::Cbor] {
            let bytes = senml::write(&records, format).unwrap();
            prop_assert_eq!(senml::parse(&bytes, format).unwrap(), records.clone());
            let changes: Vec<_> = records.iter().cloned().enumerate().map(|(i, r)| {
                if i % 2 == 0 {
                    return Change::Set(r);
                }
                Change::Remove(Selector { name: r.name, time: r.time, unit: r.unit })
            }).collect();
            let bytes = senml::write_patch(&changes, format).unwrap();
            prop_assert_eq!(senml::parse_patch(&bytes, format).unwrap(), changes);
        }
    }
}

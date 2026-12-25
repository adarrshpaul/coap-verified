//! Link lists (RFC 6690) and the translation to HTTP (RFC 8075).

use coap_verified::content_format::media_type;
use coap_verified::link::{links, write_link, Filter};
use coap_verified::{http, Code};
use proptest::prelude::*;

/// The examples of RFC 6690 section 5.
const SENSORS: &str = "</sensors>;ct=40;title=\"Sensor Index\",\n</sensors/temp>;rt=\"temperature-c\";if=\"sensor\",\n\
    </sensors/light>;rt=\"light-lux\";if=\"sensor\",\n\
    <http://www.example.com/sensors/t123>;anchor=\"/sensors/temp\";rel=\"describedby\",\n\
    </t>;anchor=\"/sensors/temp\";rel=\"alternate\"";

fn found(list: &str, query: &str) -> Vec<String> {
    let filter = Filter::parse(query).unwrap();
    let all = links(list).map(Result::unwrap);
    all.filter(|l| filter.matches(l))
        .map(|l| l.target.to_string())
        .collect()
}

#[test]
fn the_examples_of_the_rfc() {
    let all: Vec<_> = links(SENSORS).map(Result::unwrap).collect();
    assert_eq!(all.len(), 5);
    assert!(all[0].get("title").unwrap() == "Sensor Index");
    assert!(all[0].get("ct").unwrap() == "40");
    assert_eq!(all[3].target, "http://www.example.com/sensors/t123");
    assert_eq!(found(SENSORS, "rt=light-lux"), ["/sensors/light"]);
    assert_eq!(found(SENSORS, "href=/sensors*").len(), 3);
    assert_eq!(found(SENSORS, "href=/sensors"), ["/sensors"]);
    assert_eq!(found(SENSORS, "if=*").len(), 2);
    assert_eq!(found(SENSORS, "anchor=/sensors/temp").len(), 2);
    assert!(found(SENSORS, "missing=*").is_empty());
}

#[test]
fn each_relation_type_counts_alone() {
    let list = "</a>;rt=\"one two  three\";title=\"one two\";obs;if=\"\"";
    for yes in [
        "rt=one",
        "rt=two",
        "rt=three",
        "rt=thr*",
        "rt=*",
        "title=one two",
        "title=one*",
        "obs=*",
        "if=*",
        "if=",
    ] {
        assert_eq!(found(list, yes).len(), 1, "{yes}");
    }
    for no in [
        "rt=one two",
        "rt=tw",
        "rt=twoo",
        "rt=",
        "title=two",
        "obs=x",
        "rt=onex*",
        "OBS=*",
    ] {
        assert!(found(list, no).is_empty(), "{no}");
    }
    assert!(Filter::parse("rt").is_none() && Filter::parse("=x").is_none());
}

/// The start of a path as a filter: Zephyr read past the end here (CVE-2026-18416).
#[test]
fn a_filter_that_is_shorter_than_the_path() {
    let list = "</temperature>;rt=\"temperature\"";
    for n in 0.."temperature".len() {
        let start = &"temperature"[..n];
        assert!(found(list, &format!("href=/{start}")).is_empty(), "{start}");
        assert_eq!(found(list, &format!("href=/{start}*")).len(), 1, "{start}");
        assert!(found(list, &format!("rt={start}")).is_empty(), "{start}");
    }
}

#[test]
fn separators_inside_quotes_and_targets() {
    let list = r#"</a,b;c>;title="x,y;z \"q\" \\",</d>"#;
    let all: Vec<_> = links(list).map(Result::unwrap).collect();
    assert_eq!(
        (all[0].target, all[1].target, all.len()),
        ("/a,b;c", "/d", 2)
    );
    assert_eq!(all[0].get("title").unwrap().to_string(), r#"x,y;z "q" \"#);
}

#[test]
fn damaged_lists() {
    assert_eq!(links("").count(), 0);
    for bad in [
        "a",
        "<a",
        "</a>x",
        "</a>;",
        "</a>;=b",
        "</a>;b=",
        "</a>;b=\"c",
        "</a>;b=\"c\\\"",
        "</a>,",
        "</a>,,</b>",
        "</a b>",
        "</a>;href=\"/b\"",
        "</a>;b=c\"d",
        "</a>;b c",
        "</a>;b=\"c\"d",
        "<<a>>",
    ] {
        assert!(links(bad).any(|l| l.is_err()), "{bad}");
    }
}

#[test]
fn a_target_or_a_name_cannot_add_a_link() {
    let mut out = String::new();
    for bad in ["/a>,</b", "/a b", "/a\n", "/\"a"] {
        assert!(write_link(&mut out, bad, &[]).is_err(), "{bad:?}");
    }
    for bad in ["", "href", "a;b", "a=b", "a,b"] {
        assert!(
            write_link(&mut out, "/a", &[(bad, None)]).is_err(),
            "{bad:?}"
        );
    }
}

/// RFC 8075 table 2, RFC 8132, RFC 8516 and RFC 8768.
#[test]
fn status_codes() {
    let c = |class, detail| Code { class, detail };
    for (code, payload, want) in [
        (c(2, 1), false, Some(201)),
        (c(2, 2), true, Some(200)),
        (c(2, 2), false, Some(204)),
        (c(2, 3), false, Some(304)),
        (c(2, 4), true, Some(200)),
        (c(2, 4), false, Some(204)),
        (c(2, 5), false, Some(200)),
        (c(2, 31), false, None),
        (c(4, 0), true, Some(400)),
        (c(4, 1), true, Some(403)),
        (c(4, 2), true, Some(500)),
        (c(4, 3), true, Some(403)),
        (c(4, 4), true, Some(404)),
        (c(4, 5), true, Some(400)),
        (c(4, 6), true, Some(406)),
        (c(4, 8), true, None),
        (c(4, 9), true, Some(409)),
        (c(4, 12), true, Some(412)),
        (c(4, 13), true, Some(413)),
        (c(4, 15), true, Some(415)),
        (c(4, 22), true, Some(422)),
        (c(4, 29), true, Some(429)),
        (c(4, 30), true, Some(400)),
        (c(5, 0), true, Some(500)),
        (c(5, 1), true, Some(501)),
        (c(5, 2), true, Some(502)),
        (c(5, 3), true, Some(503)),
        (c(5, 4), true, Some(504)),
        (c(5, 5), true, Some(502)),
        (c(5, 8), true, Some(508)),
        (c(5, 30), true, Some(500)),
        (c(0, 1), true, None),
        (c(0, 0), false, None),
        (c(7, 1), true, None),
    ] {
        assert_eq!(http::status(code, payload), want, "{code:?} {payload}");
    }
}

#[test]
fn methods_and_media_types() {
    assert_eq!(http::method("HEAD"), Some(Code::GET));
    assert_eq!(http::method("PATCH"), Some(Code::PATCH));
    assert_eq!(http::method("get"), None);
    assert_eq!(http::method("CONNECT"), None);
    let cf = http::content_format;
    assert_eq!(cf("text/plain", ""), Some(0));
    assert_eq!(cf("text/plain; charset=iso-8859-1", ""), None);
    assert_eq!(
        cf("application/json;charset=\"utf-8\"", "identity"),
        Some(50)
    );
    assert_eq!(cf("application/json", "deflate"), Some(11050));
    assert_eq!(cf("application/json", "br"), None);
    assert_eq!(cf("application/cose; cose-type=cose-mac0", ""), Some(17));
    assert_eq!(cf("application/cose", ""), None);
    assert_eq!(cf("application/unknown", ""), None);
    // Each number of the IANA table comes back.
    for number in 0..=u16::MAX {
        if let Some((media, coding)) = media_type(number) {
            assert_eq!(cf(media, coding), Some(number), "{media} {coding}");
        }
    }
}

proptest! {
    #[test]
    fn no_text_can_stop_the_reader(list in "\\PC{0,60}", query in "\\PC{0,20}") {
        for l in links(&list).flatten() {
            l.attributes().for_each(|(_, v)| drop(v.map(|v| v.to_string())));
            Filter::parse(&query).map(|f| f.matches(&l));
        }
        http::content_format(&list, &query);
    }

    /// Random text rarely has the shape of a list, so build it from its own signs.
    #[test]
    fn no_list_can_stop_the_reader(list in "[<>/;,=\"\\\\ab* ]{0,40}", query in "(rt|a|href)=[ab/ ]{0,4}\\*?") {
        let filter = Filter::parse(&query).unwrap();
        for l in links(&list).flatten() {
            filter.matches(&l);
        }
    }

    #[test]
    fn what_we_write_we_read(target in "/[a-z0-9/,;=%-]{0,12}", name in "[a-z][a-z0-9-]{0,5}", value in "\\PC{0,12}", end in "[a-z]{0,3}") {
        prop_assume!(name != "href" && name != "x");
        let mut out = String::new();
        write_link(&mut out, &target, &[(&name, Some(&value)), ("x", None)]).unwrap();
        out.push(',');
        write_link(&mut out, "/last", &[]).unwrap();
        let all: Vec<_> = links(&out).map(Result::unwrap).collect();
        prop_assert_eq!(all.len(), 2);
        prop_assert_eq!(all[0].target, target.as_str());
        prop_assert_eq!(all[0].get(&name).unwrap().to_string(), value.clone());
        prop_assert!(all[0].attributes().any(|a| a.0 == "x" && a.1.is_none()));
        // The simple rule for a list of relation types, as an independent check.
        let list = ["rt", "if", "rel", "rev"].contains(&name.as_str());
        let query = format!("{name}={end}*");
        let want = if list && !value.is_empty() {
            value.split(' ').any(|p| !p.is_empty() && p.starts_with(&end))
        } else {
            value.starts_with(&end)
        };
        prop_assert_eq!(Filter::parse(&query).unwrap().matches(&all[0]), want);
    }
}

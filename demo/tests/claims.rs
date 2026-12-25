//! What the website says about its simulated runs and the byte inspector.

use coap_demo::inspect::inspect;
use coap_demo::sim::{divergence, run, Settings, Trace};

fn both(seed: u32, loss: u8, late: u8) -> [Trace; 2] {
    [true, false].map(|state_saved| {
        run(Settings {
            seed,
            loss,
            late,
            state_saved,
        })
    })
}

#[test]
fn with_its_state_the_lock_never_accepts_a_number_twice_and_without_it_the_checker_sees_it() {
    for seed in 0..500 {
        for (loss, late) in [(0, 0), (15, 10), (40, 30), (60, 60)] {
            let [kept, lost] = both(seed, loss, late);
            assert_eq!(kept.broken_at(), None, "seed {seed}, {loss}%, {late}%");
            // The recording is the first message. If the lock never got it, nothing is repeated.
            let got_it = lost
                .steps
                .iter()
                .take_while(|s| s.who != "attacker")
                .any(|s| s.what.starts_with("accepts number 0,"));
            assert_eq!(lost.broken_at().is_some(), got_it, "seed {seed}");
        }
    }
}

#[test]
fn both_runs_are_the_same_until_the_power_loss() {
    for seed in 0..50 {
        let [kept, lost] = both(seed, 15, 10);
        let split = divergence(&kept, &lost).expect("they differ");
        assert!(kept.steps[split].what.starts_with("power loss"));
    }
}

#[test]
fn the_published_trace_is_the_one_that_a_new_run_gives() {
    let [kept, lost] = both(7, 15, 10);
    let fresh = format!(
        "{{\"kept\":{},\"lost\":{}}}",
        kept.to_json(),
        lost.to_json()
    );
    assert_eq!(include_str!("../data/trace-7.json").trim_end(), fresh);
}

#[test]
fn the_inspector_agrees_with_the_published_packets() {
    let mut count = 0;
    for line in include_str!("../../vectors/coap-udp.csv").lines().skip(1) {
        let mut parts = line.splitn(4, ',');
        let (hex, result) = (parts.next().unwrap(), parts.next().unwrap());
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let report = inspect(&bytes);
        assert_eq!(report.valid(), result == "ok", "{line}");
        assert_eq!(
            report.problems.iter().any(|p| p.level == "error"),
            result != "ok"
        );
        count += 1;
    }
    assert_eq!(count, 25);
}

#[test]
fn the_inspector_shows_each_byte_one_time_and_never_stops() {
    let mut x = 1u64;
    for n in 0..200_000usize {
        let mut bytes = vec![0x40 | (n % 9) as u8, 1, 0, 7];
        for _ in 0..n % 40 {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            bytes.push((x >> 56) as u8);
        }
        let mut at = 0;
        for f in inspect(&bytes).fields {
            assert_eq!(f.start, at, "{bytes:02x?}");
            assert!(f.end > f.start);
            at = f.end;
        }
        assert_eq!(at, bytes.len(), "{bytes:02x?}");
    }
}

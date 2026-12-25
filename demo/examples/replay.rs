//! The incident of the website, in a terminal: `cargo run -p coap-demo --example replay -- 7`
//!
//! `--json` writes both traces, as the website uses them.

use coap_demo::sim::{divergence, run, Settings, Trace, PROPERTY, RULE};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let numbers: Vec<u32> = args.iter().filter_map(|a| a.parse().ok()).collect();
    let part = |i, default| numbers.get(i).copied().unwrap_or(default);
    let of = |state_saved| {
        run(Settings {
            seed: part(0, 7),
            loss: part(1, 15).min(60) as u8,
            late: part(2, 10).min(60) as u8,
            state_saved,
        })
    };
    let (kept, lost) = (of(true), of(false));
    if args.iter().any(|a| a == "--json") {
        println!(
            "{{\"kept\":{},\"lost\":{}}}",
            kept.to_json(),
            lost.to_json()
        );
        return;
    }
    println!("property  {PROPERTY}\nrule      {RULE}");
    let s = kept.settings;
    println!(
        "seed      {}   loss {}%   late {}%\n",
        s.seed, s.loss, s.late
    );
    let split = divergence(&kept, &lost).unwrap_or(kept.steps.len());
    show("the same in both runs", &kept, 0..split);
    show("A: state restored", &kept, split..kept.steps.len());
    show("B: state not restored", &lost, split..lost.steps.len());
    for (name, trace) in [("A", &kept), ("B", &lost)] {
        match trace.broken_at() {
            None => println!("{name}  holds in {} steps", trace.steps.len()),
            Some(i) => println!(
                "{name}  BROKEN at step {}: number {} accepted a second time",
                i + 1,
                trace.number
            ),
        }
    }
}

fn show(title: &str, trace: &Trace, steps: std::ops::Range<usize>) {
    println!("{title}");
    for i in steps {
        let s = &trace.steps[i];
        let door = if s.open { "open" } else { "locked" };
        let mark = if s.broken { "  <- broken" } else { "" };
        println!(
            "{:>4} {:>7} ms  {:<8}  {:<46} next {:<2} door {door}{mark}",
            i + 1,
            s.at,
            s.who,
            s.what,
            s.expects
        );
    }
    println!();
}

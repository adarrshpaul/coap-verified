// Printed by the two commands on 2026-12-25. Run them again after a change, and copy the output here.
export const measured = { date: '2026-12-25', commit: '4a15421', machine: 'Apple M5, one core, Rust 1.97.1' };

export const speed = {
  command: 'cargo run --release --example throughput',
  rows: [
    ['Read one request of 21 bytes', '8 to 19 ns', '51 to 126 million per second'],
    ['Receive a request, check for repetition, answer', '1,522 to 1,578 ns', '0.63 to 0.66 million per second'],
  ],
};

// MiB: after half of the messages, after all, and when their time is over. The mode with the higher value.
export const heap = {
  command: 'cargo test --release --test memory_limits -- --nocapture',
  rows: [
    ['40,000 small requests', 8.2, 8.2, 0.3],
    ['40,000 requests that never finish', 8.1, 8.1, 0.3],
    ['40,000 tokens of 8 bytes', 8.3, 8.3, 0.3],
    ['20,000 tokens of 60,000 bytes', 16.5, 16.4, 0.3],
    ['20,000 unfinished requests, 60,000 bytes of options', 16.7, 16.6, 0.3],
    ['40,000 uploads without an end', 8.6, 8.6, 0.3],
    ['25,000 uploads, 60,000 bytes of options', 24.8, 24.7, 0.3],
    ['25,000 observers with a body of 60,000 bytes', 24.3, 24.3, 16.3],
  ],
};

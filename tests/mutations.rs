//! The checks of `checks` on random and mutated input. The seed is fixed, so
//! that a failure can be repeated; `cargo fuzz` looks for new inputs (`fuzz/`).
mod checks;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, count: usize) -> usize {
        (self.next() % count as u64) as usize
    }

    fn bytes(&mut self, maximum: usize) -> Vec<u8> {
        let length = self.below(maximum + 1);
        (0..length).map(|_| self.next() as u8).collect()
    }

    fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut data = seed.to_vec();
        for _ in 0..self.below(5) {
            match self.below(4) {
                0 if !data.is_empty() => {
                    let at = self.below(data.len());
                    data[at] ^= 1 << self.below(8);
                }
                1 if !data.is_empty() => {
                    let at = self.below(data.len());
                    data[at] = self.next() as u8;
                }
                2 => {
                    let at = self.below(data.len() + 1);
                    let extra = self.bytes(8);
                    data.splice(at..at, extra);
                }
                _ => {
                    let length = self.below(data.len() + 1);
                    data.truncate(length);
                }
            }
        }
        data
    }
}

type Check = (&'static str, fn(&[u8]), fn() -> Vec<Vec<u8>>);
const CHECKS: [Check; 4] = [
    ("request", checks::request, checks::request_seeds),
    ("qpack", checks::qpack, checks::qpack_seeds),
    ("streams", checks::streams, checks::stream_seeds),
    ("values", checks::values, checks::value_seeds),
];
const ROUNDS: usize = 100_000;

#[test]
fn random_and_mutated_input() {
    let mut rng = Rng(0x6e65_7875_7833);
    for (_, check, seeds) in CHECKS {
        let seeds = seeds();
        for round in 0..ROUNDS {
            let message = match round % 4 {
                0 => rng.bytes(64),
                _ => rng.mutate(&seeds[round % seeds.len()]),
            };
            // Small limits less often, since they end most checks early.
            let flags = rng.next() as u8 & if round % 8 == 1 { 0xff } else { 0xfe };
            check(&[&[flags, rng.next() as u8], &message[..]].concat());
        }
    }
}

#[test]
fn seeds_are_whole() {
    checks::seeds_are_whole();
}

/// Writes the first inputs of `cargo fuzz`.
#[test]
#[ignore = "writes to fuzz/corpus"]
fn fuzz_corpus() {
    for (target, _, seeds) in CHECKS {
        let directory = format!("{}/fuzz/corpus/{target}", env!("CARGO_MANIFEST_DIR"));
        std::fs::create_dir_all(&directory).unwrap();
        for (number, seed) in seeds().iter().enumerate() {
            for flags in 0..8 {
                let input = [&[flags, 2], &seed[..]].concat();
                std::fs::write(format!("{directory}/seed-{number}-{flags}"), input).unwrap();
            }
        }
    }
}

//! Deterministic hostile-input corpus for DNS validation.
//!
//! It complements the targeted injection tests: random malformed names and
//! rdata must return a validation error or a canonical value, never panic.

use neodns_core::{RecordType, normalize_record_name, normalize_zone_name, validate_record};

fn next(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state
}

fn random_text(state: &mut u64, max_chars: usize) -> String {
    let alphabet = [
        'a', 'Z', '0', '-', '.', '_', '*', ';', '"', '\\', '\n', '\r', '\0', ' ', '/', ':', '[',
        ']', '{', '}', 'é',
    ];
    let length = usize::try_from(next(state) % (max_chars as u64 + 1)).unwrap_or(0);
    (0..length)
        .map(|_| alphabet[usize::try_from(next(state) % alphabet.len() as u64).unwrap_or(0)])
        .collect()
}

#[test]
fn random_names_and_rdata_never_panic() {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    for _ in 0..4_000 {
        let name = random_text(&mut state, 80);
        let value = random_text(&mut state, 80);
        let _ = normalize_zone_name(&name);
        for kind in RecordType::ALL {
            let _ = normalize_record_name(&name, kind);
            let _ = validate_record(kind, &name, &value, Some(300), None, None);
        }
    }
}

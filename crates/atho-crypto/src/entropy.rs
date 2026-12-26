// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! OS entropy only; failure never falls back to time, counters, or fixed seeds.
use zeroize::Zeroize;

pub(crate) fn fill(destination: &mut [u8]) -> Result<(), getrandom::Error> {
    fill_with(destination, getrandom::getrandom)
}

fn fill_with<E>(
    destination: &mut [u8],
    source: impl FnOnce(&mut [u8]) -> Result<(), E>,
) -> Result<(), E> {
    if let Err(error) = source(destination) {
        // A failing OS call may have partially filled the destination.
        destination.zeroize();
        return Err(error);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_failure_clears_partial_output_without_retry_or_fallback() {
        for length in [0, 16, 32, 48, 64, 4096] {
            let mut bytes = vec![0xa5; length];
            let mut calls = 0;
            let result = fill_with(&mut bytes, |out| {
                calls += 1;
                out.fill(0x77);
                Err("injected OS entropy failure")
            });
            assert_eq!(result, Err("injected OS entropy failure"));
            assert_eq!(calls, 1);
            assert!(bytes.iter().all(|byte| *byte == 0));
        }
    }

    #[test]
    fn entropy_success_preserves_all_source_bytes() {
        let mut bytes = [0; 48];
        assert_eq!(
            fill_with(&mut bytes, |out| {
                out.fill(0x37);
                Ok::<_, ()>(())
            }),
            Ok(())
        );
        assert_eq!(bytes, [0x37; 48]);
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Bound actual reads, including files that grow after their metadata is read.
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub(crate) enum BoundedReadError {
    #[error("file exceeds the supported size")]
    TooLarge,
    #[error(transparent)]
    Io(#[from] io::Error),
}

pub(crate) fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>, BoundedReadError> {
    let file = File::open(path)?;
    if file.metadata()?.len() > limit as u64 {
        return Err(BoundedReadError::TooLarge);
    }
    read(file, limit)
}

fn read(reader: impl Read, limit: usize) -> Result<Vec<u8>, BoundedReadError> {
    let mut bytes = Vec::new();
    reader
        .take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(BoundedReadError::TooLarge);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imported_artifact_reader_bounds_actual_bytes_and_propagates_io_errors() {
        assert_eq!(read(&b"1234"[..], 4).unwrap(), b"1234");
        assert!(read(&b""[..], 0).unwrap().is_empty());
        assert!(matches!(
            read(io::repeat(0), 4),
            Err(BoundedReadError::TooLarge)
        ));
        assert!(matches!(
            read(&b"12345"[..], 4),
            Err(BoundedReadError::TooLarge)
        ));
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::other("failed device"))
            }
        }
        assert!(matches!(read(Broken, 4), Err(BoundedReadError::Io(_))));
    }
}

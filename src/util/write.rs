// Copyright (c) F5, Inc.
//
// This source code is licensed under the Apache License, Version 2.0 license found in the
// LICENSE file in the root directory of this source tree.

//! Serialization and formatting into buffers allocated up front with fallible allocation.

use core::fmt;
use std::io;
use std::string::String;
use std::vec::Vec;

use ngx::allocator::AllocError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum JsonError {
    #[error(transparent)]
    Alloc(#[from] AllocError),
    #[error(transparent)]
    Serialize(#[from] serde_json::Error),
}

pub fn to_json<T: serde::Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, JsonError> {
    let mut len = ByteCounter(0);
    serde_json::to_writer(&mut len, value)?;

    let mut buf = Vec::new();
    buf.try_reserve_exact(len.0).map_err(|_| AllocError)?;

    serde_json::to_writer(TryVecWriter(&mut buf), value).map_err(|err| {
        if err.io_error_kind() == Some(io::ErrorKind::OutOfMemory) {
            JsonError::Alloc(AllocError)
        } else {
            JsonError::Serialize(err)
        }
    })?;

    Ok(buf)
}

/// Formats `args` into a new string of the expected length `len`.
pub fn try_format(args: fmt::Arguments<'_>, len: usize) -> Result<String, AllocError> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(len).map_err(|_| AllocError)?;
    fmt::write(&mut TryVecWriter(&mut buf), args).map_err(|_| AllocError)?;

    // SAFETY: the buffer only received string slices through fmt::Write.
    Ok(unsafe { String::from_utf8_unchecked(buf) })
}

struct ByteCounter(usize);

impl io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Appends to a vector with fallible allocation.
struct TryVecWriter<'a>(&'a mut Vec<u8>);

impl fmt::Write for TryVecWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.try_reserve(s.len()).map_err(|_| fmt::Error)?;
        self.0.extend_from_slice(s.as_bytes());
        Ok(())
    }
}

impl io::Write for TryVecWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.try_reserve(buf.len()).map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde::Serialize;

    use super::*;

    #[test]
    fn to_json_exact() {
        #[derive(Serialize)]
        struct Value<'a> {
            text: &'a str,
            list: &'a [u32],
        }

        let value = Value { text: "line\n\"quoted\"\u{1}", list: &[1, 22, 333] };

        let json = to_json(&value).unwrap();
        assert_eq!(json[..], serde_json::to_vec(&value).unwrap()[..]);
        assert_eq!(json.capacity(), json.len());
    }

    #[test]
    fn try_format_exact() {
        let out =
            try_format(format_args!("{{\"value\":{},\"text\":{:?}}}", 42, "a\"b"), 26).unwrap();

        assert_eq!(out, std::format!("{{\"value\":{},\"text\":{:?}}}", 42, "a\"b"));
        assert_eq!(out.capacity(), out.len());
    }
}

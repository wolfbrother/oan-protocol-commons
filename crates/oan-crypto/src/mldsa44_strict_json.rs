// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use std::collections::HashSet;

use serde_json::Value;

use crate::CryptoError;

const MAX_JSON_NESTING_DEPTH: usize = 64;

pub fn parse_mldsa44_json_strict(input: &str) -> Result<Value, CryptoError> {
    let mut parser = DuplicateKeyParser {
        input,
        bytes: input.as_bytes(),
        position: 0,
        depth: 0,
    };
    parser.parse_value()?;
    parser.skip_whitespace();
    if parser.position != parser.bytes.len() {
        return Err(CryptoError::InvalidProof);
    }
    serde_json::from_str(input).map_err(CryptoError::Serialization)
}

struct DuplicateKeyParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    position: usize,
    depth: usize,
}

impl DuplicateKeyParser<'_> {
    fn parse_value(&mut self) -> Result<(), CryptoError> {
        self.skip_whitespace();
        match self.peek()? {
            b'{' | b'[' if self.depth >= MAX_JSON_NESTING_DEPTH => Err(CryptoError::InvalidProof),
            b'{' => {
                self.depth += 1;
                let result = self.parse_object();
                self.depth -= 1;
                result
            }
            b'[' => {
                self.depth += 1;
                let result = self.parse_array();
                self.depth -= 1;
                result
            }
            b'"' => self.parse_string().map(|_| ()),
            b't' => self.consume_literal(b"true"),
            b'f' => self.consume_literal(b"false"),
            b'n' => self.consume_literal(b"null"),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(CryptoError::InvalidProof),
        }
    }

    fn parse_object(&mut self) -> Result<(), CryptoError> {
        self.position += 1;
        self.skip_whitespace();
        if self.consume_if(b'}') {
            return Ok(());
        }
        let mut keys = HashSet::new();
        loop {
            self.skip_whitespace();
            if !keys.insert(self.parse_string()?) {
                return Err(CryptoError::InvalidProof);
            }
            self.skip_whitespace();
            self.consume_exact(b':')?;
            self.parse_value()?;
            self.skip_whitespace();
            if self.consume_if(b'}') {
                return Ok(());
            }
            self.consume_exact(b',')?;
        }
    }

    fn parse_array(&mut self) -> Result<(), CryptoError> {
        self.position += 1;
        self.skip_whitespace();
        if self.consume_if(b']') {
            return Ok(());
        }
        loop {
            self.parse_value()?;
            self.skip_whitespace();
            if self.consume_if(b']') {
                return Ok(());
            }
            self.consume_exact(b',')?;
        }
    }

    fn parse_string(&mut self) -> Result<String, CryptoError> {
        let start = self.position;
        self.consume_exact(b'"')?;
        let mut escaped = false;
        while self.position < self.bytes.len() {
            let byte = self.bytes[self.position];
            self.position += 1;
            if escaped {
                escaped = false;
                continue;
            }
            match byte {
                b'\\' => escaped = true,
                b'"' => {
                    return serde_json::from_str(&self.input[start..self.position])
                        .map_err(CryptoError::Serialization)
                }
                0x00..=0x1f => return Err(CryptoError::InvalidProof),
                _ => {}
            }
        }
        Err(CryptoError::InvalidProof)
    }

    fn parse_number(&mut self) -> Result<(), CryptoError> {
        let start = self.position;
        while self.position < self.bytes.len()
            && !matches!(
                self.bytes[self.position],
                b' ' | b'\n' | b'\r' | b'\t' | b',' | b']' | b'}'
            )
        {
            self.position += 1;
        }
        let number = serde_json::from_str::<serde_json::Number>(&self.input[start..self.position])
            .map_err(CryptoError::Serialization)?;
        const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
        let valid = number
            .as_i64()
            .map(|value| value.unsigned_abs() <= MAX_SAFE_INTEGER)
            .or_else(|| number.as_u64().map(|value| value <= MAX_SAFE_INTEGER))
            .or_else(|| {
                number.as_f64().map(|value| {
                    value.is_finite()
                        && (value.fract() != 0.0 || value.abs() <= MAX_SAFE_INTEGER as f64)
                })
            })
            .unwrap_or(false);
        valid.then_some(()).ok_or(CryptoError::InvalidProof)
    }

    fn consume_literal(&mut self, literal: &[u8]) -> Result<(), CryptoError> {
        if self.bytes.get(self.position..self.position + literal.len()) == Some(literal) {
            self.position += literal.len();
            Ok(())
        } else {
            Err(CryptoError::InvalidProof)
        }
    }

    fn skip_whitespace(&mut self) {
        while self.position < self.bytes.len()
            && matches!(self.bytes[self.position], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.position += 1;
        }
    }

    fn peek(&self) -> Result<u8, CryptoError> {
        self.bytes
            .get(self.position)
            .copied()
            .ok_or(CryptoError::InvalidProof)
    }

    fn consume_if(&mut self, expected: u8) -> bool {
        if self.bytes.get(self.position) == Some(&expected) {
            self.position += 1;
            true
        } else {
            false
        }
    }

    fn consume_exact(&mut self, expected: u8) -> Result<(), CryptoError> {
        self.consume_if(expected)
            .then_some(())
            .ok_or(CryptoError::InvalidProof)
    }
}


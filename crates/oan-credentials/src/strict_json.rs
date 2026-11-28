// Copyright (c) 2026 OpenAgenet contributors
//
// Initial author: JINLIANG XU
// Email: jlxufly@gmail.com

use std::collections::HashSet;

const MAX_JSON_NESTING_DEPTH: usize = 64;

pub(crate) fn reject_duplicate_json_keys(input: &str) -> Result<(), ()> {
    let mut parser = DuplicateKeyParser {
        input,
        bytes: input.as_bytes(),
        position: 0,
        depth: 0,
    };
    parser.parse_value()?;
    parser.skip_whitespace();
    (parser.position == parser.bytes.len())
        .then_some(())
        .ok_or(())
}

struct DuplicateKeyParser<'a> {
    input: &'a str,
    bytes: &'a [u8],
    position: usize,
    depth: usize,
}

impl DuplicateKeyParser<'_> {
    fn parse_value(&mut self) -> Result<(), ()> {
        self.skip_whitespace();
        match self.peek()? {
            b'{' | b'[' if self.depth >= MAX_JSON_NESTING_DEPTH => Err(()),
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
            _ => Err(()),
        }
    }

    fn parse_object(&mut self) -> Result<(), ()> {
        self.position += 1;
        self.skip_whitespace();
        if self.consume_if(b'}') {
            return Ok(());
        }
        let mut keys = HashSet::new();
        loop {
            self.skip_whitespace();
            if !keys.insert(self.parse_string()?) {
                return Err(());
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

    fn parse_array(&mut self) -> Result<(), ()> {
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

    fn parse_string(&mut self) -> Result<String, ()> {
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
                    return serde_json::from_str(&self.input[start..self.position]).map_err(|_| ())
                }
                0x00..=0x1f => return Err(()),
                _ => {}
            }
        }
        Err(())
    }

    fn parse_number(&mut self) -> Result<(), ()> {
        let start = self.position;
        while self.position < self.bytes.len()
            && !matches!(
                self.bytes[self.position],
                b' ' | b'\n' | b'\r' | b'\t' | b',' | b']' | b'}'
            )
        {
            self.position += 1;
        }
        serde_json::from_str::<serde_json::Number>(&self.input[start..self.position])
            .map(|_| ())
            .map_err(|_| ())
    }

    fn consume_literal(&mut self, literal: &[u8]) -> Result<(), ()> {
        if self.bytes.get(self.position..self.position + literal.len()) == Some(literal) {
            self.position += literal.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn skip_whitespace(&mut self) {
        while self.position < self.bytes.len()
            && matches!(self.bytes[self.position], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.position += 1;
        }
    }

    fn peek(&self) -> Result<u8, ()> {
        self.bytes.get(self.position).copied().ok_or(())
    }

    fn consume_if(&mut self, expected: u8) -> bool {
        if self.bytes.get(self.position) == Some(&expected) {
            self.position += 1;
            true
        } else {
            false
        }
    }

    fn consume_exact(&mut self, expected: u8) -> Result<(), ()> {
        self.consume_if(expected).then_some(()).ok_or(())
    }
}


//! The few CBOR items that a transaction is made of, written straight into a buffer.

/// A buffer of CBOR items.
#[derive(Default)]
pub struct Writer(Vec<u8>);

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    /// The bytes written so far.
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// An item head: the major type and the argument, in the shortest form.
    fn head(&mut self, major: u8, argument: u64) -> &mut Self {
        let major = major << 5;
        match argument {
            0..=23 => self.0.push(major | argument as u8),
            24..=0xff => self.0.extend_from_slice(&[major | 24, argument as u8]),
            0x100..=0xffff => {
                self.0.push(major | 25);
                self.0.extend_from_slice(&(argument as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                self.0.push(major | 26);
                self.0.extend_from_slice(&(argument as u32).to_be_bytes());
            }
            _ => {
                self.0.push(major | 27);
                self.0.extend_from_slice(&argument.to_be_bytes());
            }
        }
        self
    }

    pub fn unsigned(&mut self, number: u64) -> &mut Self {
        self.head(0, number)
    }

    /// A signed integer: a negative one is written as the unsigned `-1 - number`.
    pub fn integer(&mut self, number: i64) -> &mut Self {
        if number >= 0 {
            self.head(0, number as u64)
        } else {
            self.head(1, (-1 - number) as u64)
        }
    }

    pub fn bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.head(2, bytes.len() as u64);
        self.0.extend_from_slice(bytes);
        self
    }

    /// A byte string of indefinite length, in chunks of at most 64 bytes.
    pub fn chunked_bytes(&mut self, bytes: &[u8]) -> &mut Self {
        self.0.push(0x5f);
        for chunk in bytes.chunks(64) {
            self.bytes(chunk);
        }
        self.0.push(0xff);
        self
    }

    pub fn array(&mut self, length: usize) -> &mut Self {
        self.head(4, length as u64)
    }

    pub fn map(&mut self, length: usize) -> &mut Self {
        self.head(5, length as u64)
    }

    pub fn tag(&mut self, tag: u64) -> &mut Self {
        self.head(6, tag)
    }

    /// An item already written.
    pub fn raw(&mut self, item: &[u8]) -> &mut Self {
        self.0.extend_from_slice(item);
        self
    }

    pub const TRUE: u8 = 0xf5;
    pub const NULL: u8 = 0xf6;

    pub fn simple(&mut self, value: u8) -> &mut Self {
        self.0.push(value);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads_are_the_shortest_form() {
        let mut writer = Writer::new();
        writer
            .unsigned(23)
            .unsigned(24)
            .unsigned(256)
            .unsigned(65536)
            .unsigned(1 << 32)
            .integer(-1)
            .integer(-25);
        assert_eq!(
            writer.into_bytes(),
            [
                0x17, 0x18, 0x18, 0x19, 0x01, 0x00, 0x1a, 0x00, 0x01, 0x00, 0x00, 0x1b, 0, 0, 0, 1,
                0, 0, 0, 0, 0x20, 0x38, 0x18
            ]
        );
    }
}

//! Plutus data as the CBOR the ledger reads: the redeemer of a transaction and the parameters
//! applied to a script.

use crate::cbor::Writer;
use verifiable_encryption_onchain_vectors::data::Data;

/// The CBOR of a data value. A byte string longer than 64 bytes is written as chunks of at most
/// 64, as the ledger writes it.
pub fn encode(value: &Data) -> Vec<u8> {
    let mut writer = Writer::new();
    write(&mut writer, value);
    writer.into_bytes()
}

fn write(writer: &mut Writer, value: &Data) {
    match value {
        Data::Integer(number) => {
            writer.integer(*number);
        }
        Data::Bytes(bytes) if bytes.len() <= 64 => {
            writer.bytes(bytes);
        }
        Data::Bytes(bytes) => {
            writer.chunked_bytes(bytes);
        }
        Data::List(items) => {
            writer.array(items.len());
            for item in items {
                write(writer, item);
            }
        }
        Data::Constructor(index, fields) => {
            assert!(*index < 7, "a constructor index above 6 has another tag");
            writer.tag(121 + index).array(fields.len());
            for field in fields {
                write(writer, field);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_constructor_is_a_tagged_list_and_a_long_string_is_chunked() {
        let value = Data::Constructor(1, vec![Data::Integer(-3), Data::Bytes(vec![7; 65])]);
        let bytes = encode(&value);
        // tag 122, two fields, -3, then an indefinite string of a chunk of 64 and a chunk of 1
        assert_eq!(&bytes[..4], &[0xd8, 0x7a, 0x82, 0x22]);
        assert_eq!(bytes[4], 0x5f);
        assert_eq!(&bytes[5..7], &[0x58, 0x40]);
        assert_eq!(bytes[bytes.len() - 1], 0xff);
        assert_eq!(bytes.len(), 4 + 1 + (2 + 64) + (1 + 1) + 1);
    }
}

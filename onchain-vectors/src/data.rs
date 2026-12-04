//! Plutus data in the textual form that `aiken uplc eval` reads as an argument.

/// A Plutus data value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Data {
    Integer(i64),
    Bytes(Vec<u8>),
    List(Vec<Data>),
    Constructor(u64, Vec<Data>),
}

impl Data {
    /// The value as the text `Constr 0 [I 1, B #ab]`.
    pub fn text(&self) -> String {
        match self {
            Data::Integer(value) => format!("I {value}"),
            Data::Bytes(bytes) => format!("B #{}", hex(bytes)),
            Data::List(items) => format!("List [{}]", join(items)),
            Data::Constructor(index, fields) => format!("Constr {index} [{}]", join(fields)),
        }
    }

    /// The value as a constant term of a program: the argument given to a script.
    pub fn argument(&self) -> String {
        format!("(con data ({}))", self.text())
    }
}

fn join(items: &[Data]) -> String {
    items.iter().map(Data::text).collect::<Vec<_>>().join(", ")
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_shape_has_its_text() {
        let value = Data::Constructor(
            0,
            vec![
                Data::Integer(-3),
                Data::Bytes(vec![0x00, 0xab]),
                Data::List(vec![Data::Bytes(vec![]), Data::List(vec![])]),
            ],
        );
        assert_eq!(
            value.argument(),
            "(con data (Constr 0 [I -3, B #00ab, List [B #, List []]]))"
        );
    }
}

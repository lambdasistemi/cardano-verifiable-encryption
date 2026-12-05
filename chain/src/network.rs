//! The networks the commands name, and what each says about an address.

/// A network the commands build for. Two of them are test networks and share one network id: an
/// output cannot say which of the two holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Network {
    /// The one-node network of the live test.
    Local,
    /// The public pre-production test network.
    Preprod,
    Mainnet,
}

impl Network {
    pub fn parse(text: &str) -> Result<Network, String> {
        match text {
            "local" => Ok(Network::Local),
            "preprod" => Ok(Network::Preprod),
            "mainnet" => Ok(Network::Mainnet),
            other => Err(format!(
                "network: {other} is not one of local, preprod and mainnet"
            )),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Network::Local => "local",
            Network::Preprod => "preprod",
            Network::Mainnet => "mainnet",
        }
    }

    /// The network id a transaction body and an address carry: 0 for a test network, 1 for mainnet.
    pub fn id(self) -> u8 {
        u8::from(self == Network::Mainnet)
    }

    pub fn is_test(self) -> bool {
        self != Network::Mainnet
    }

    /// The network magic a node of this network answers to: 42 for the pinned genesis of the local
    /// network, 1 for preprod, 764824073 for mainnet. A node of another magic refuses a connection
    /// that names this one.
    pub fn magic(self) -> u64 {
        match self {
            Network::Local => 42,
            Network::Preprod => 1,
            Network::Mainnet => 764_824_073,
        }
    }

    /// What an address of this network id is called in a message.
    pub fn kind_of_id(id: u8) -> &'static str {
        if id == 1 {
            "mainnet"
        } else {
            "a test network"
        }
    }
}

/// The network id in the header of an address.
pub fn address_network_id(address: &[u8]) -> Option<u8> {
    address.first().map(|header| header & 0x0f)
}

/// The key hash of the payment part of an address, when that part is a key: the base, pointer and
/// enterprise addresses of the Shelley era.
pub fn payment_key_hash(address: &[u8]) -> Option<[u8; 28]> {
    let header = *address.first()?;
    let kind = header >> 4;
    // 0 base (key, key), 2 base (key, script), 4 pointer (key), 6 enterprise (key)
    if !matches!(kind, 0 | 2 | 4 | 6) {
        return None;
    }
    address.get(1..29)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_network_has_its_own_magic() {
        let magics: Vec<u64> = [Network::Local, Network::Preprod, Network::Mainnet]
            .iter()
            .map(|network| network.magic())
            .collect();
        assert_eq!(magics, vec![42, 1, 764_824_073]);
    }

    #[test]
    fn three_names_and_two_ids() {
        assert_eq!(Network::parse("local").unwrap().id(), 0);
        assert_eq!(Network::parse("preprod").unwrap().id(), 0);
        assert_eq!(Network::parse("mainnet").unwrap().id(), 1);
        assert!(Network::parse("testnet").is_err());
        assert!(Network::Local.is_test() && Network::Preprod.is_test());
        assert!(!Network::Mainnet.is_test());
    }

    #[test]
    fn an_address_header_holds_the_network_id_and_the_kind_of_payment_part() {
        let mut address = vec![0x71];
        address.extend_from_slice(&[7; 28]);
        assert_eq!(address_network_id(&address), Some(1));
        assert_eq!(
            payment_key_hash(&address),
            None,
            "0x71 is an enterprise script address"
        );
        address[0] = 0x61;
        assert_eq!(address_network_id(&address), Some(1));
        assert_eq!(payment_key_hash(&address), Some([7; 28]));
        address[0] = 0x60;
        assert_eq!(address_network_id(&address), Some(0));
        assert_eq!(payment_key_hash(&[0x60]), None);
    }
}

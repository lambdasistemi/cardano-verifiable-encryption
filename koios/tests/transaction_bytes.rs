//! The bytes of a transaction as a service serves them: one row for the asked transaction, or none.
//! The answers here are written by the test; the transport rule that a partial answer is refused is
//! the one of every request and is tested with it.

use std::cell::RefCell;
use verifiable_encryption_chain::network::Network;
use verifiable_encryption_koios::{Http, HttpError, Koios};

const ASKED: [u8; 32] = [0x11; 32];

/// A service that has a genesis of preprod and answers the one `tx_cbor` request with `answer`.
struct Service {
    answer: String,
    asked: RefCell<Vec<String>>,
}

impl Http for Service {
    fn get(&self, path: &str) -> Result<String, HttpError> {
        match path {
            "/genesis" => Ok(r#"[{"networkmagic": "1"}]"#.to_string()),
            other => Err(HttpError(format!("unexpected GET {other}"))),
        }
    }

    fn post(&self, path: &str, body: &str) -> Result<String, HttpError> {
        self.asked.borrow_mut().push(format!("{path} {body}"));
        match path {
            "/tx_cbor" => Ok(self.answer.clone()),
            other => Err(HttpError(format!("unexpected POST {other}"))),
        }
    }
}

fn bytes_of(answer: &str) -> Result<Option<Vec<u8>>, String> {
    let service = Service {
        answer: answer.to_string(),
        asked: RefCell::new(Vec::new()),
    };
    let koios = Koios::new(service, Network::Preprod, "a test service".to_string());
    let result = koios.transaction_bytes(&ASKED);
    let asked = koios.into_http().asked.take();
    assert_eq!(
        asked,
        vec![format!(
            "/tx_cbor {{\"_tx_hashes\":[\"{}\"]}}",
            "11".repeat(32)
        )],
        "the one transaction is asked for, by its identifier"
    );
    result
}

fn row(identifier: &str, cbor: &str) -> String {
    format!(r#"{{"tx_hash": "{identifier}", "cbor": {cbor}}}"#)
}

#[test]
fn a_service_with_no_such_transaction_gives_none() {
    assert_eq!(bytes_of("[]"), Ok(None));
}

#[test]
fn one_row_for_the_asked_transaction_gives_its_bytes() {
    let answer = format!("[{}]", row(&"11".repeat(32), r#""84a40081""#));
    assert_eq!(bytes_of(&answer), Ok(Some(vec![0x84, 0xa4, 0x00, 0x81])));
}

#[test]
fn a_row_for_another_transaction_is_refused() {
    let answer = format!("[{}]", row(&"22".repeat(32), r#""84a4""#));
    assert!(bytes_of(&answer)
        .unwrap_err()
        .contains("another transaction"));
}

#[test]
fn two_rows_for_one_transaction_are_refused() {
    let one = row(&"11".repeat(32), r#""84a4""#);
    assert!(bytes_of(&format!("[{one}, {one}]"))
        .unwrap_err()
        .contains("more than one row"));
}

#[test]
fn a_row_without_bytes_or_with_bytes_that_are_not_hexadecimal_is_refused() {
    for cbor in ["null", r#""zz""#] {
        let answer = format!("[{}]", row(&"11".repeat(32), cbor));
        assert!(bytes_of(&answer).is_err(), "{cbor}");
    }
}

#[test]
fn text_that_is_not_whole_json_is_refused() {
    assert!(bytes_of(r#"[{"tx_hash": "1111"#)
        .unwrap_err()
        .contains("not whole JSON"));
}

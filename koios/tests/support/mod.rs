// Each test binary that includes this module uses part of it.
#![allow(dead_code)]

//! The responses recorded from the real preprod Koios, and a transport that answers from them.

use serde_json::Value;
use std::cell::RefCell;
use std::collections::VecDeque;
use verifiable_encryption_koios::{Http, HttpError};

pub const BASE: &str = "https://preprod.koios.rest/api/v1";

/// A response recorded from the real service, with the request it answers and the day it was
/// recorded.
pub struct Recorded {
    pub method: String,
    pub path: String,
    pub request_body: Option<Value>,
    pub recorded: String,
    pub response: String,
}

pub fn recorded(name: &str) -> Recorded {
    let file = format!("{}/tests/data/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let document: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let text = |field: &str| document[field].as_str().unwrap().to_string();
    let url = text("url");
    assert_eq!(
        text("status").trim(),
        "HTTP/2 200",
        "{name}: a recorded answer is a success"
    );
    let request = text("request_body");
    Recorded {
        method: text("method"),
        path: url
            .strip_prefix(BASE)
            .expect("a preprod Koios url")
            .to_string(),
        request_body: (!request.is_empty()).then(|| serde_json::from_str(&request).unwrap()),
        recorded: text("recorded"),
        response: text("response"),
    }
}

/// The recorded response cut where only part of it arrived.
pub fn truncated(response: &str) -> String {
    response[..response.len() / 2].to_string()
}

/// A transport that answers the requests of recorded examples, and says what it was asked. A request
/// that is not exactly the recorded one (the same path and query, and for a POST the same JSON)
/// is answered with a failure that names the difference. An example may be answered by a sequence of
/// responses, one for each time it is asked, the last one for every time after.
pub struct Canned {
    answers: Vec<Answer>,
    seen: RefCell<Vec<String>>,
}

struct Answer {
    key: String,
    request: Option<Value>,
    responses: RefCell<VecDeque<Result<String, HttpError>>>,
}

impl Canned {
    pub fn new() -> Canned {
        Canned {
            answers: Vec::new(),
            seen: RefCell::new(Vec::new()),
        }
    }

    /// Answers the request of the example with its recorded response.
    pub fn with(self, name: &str) -> Canned {
        let example = recorded(name);
        let response = example.response.clone();
        self.with_response(name, Ok(response))
    }

    /// Answers the request of the example with this instead of its response.
    pub fn with_response(self, name: &str, response: Result<String, HttpError>) -> Canned {
        self.with_sequence(name, vec![response])
    }

    /// Answers the request of the example with these, one each time it is asked.
    pub fn with_sequence(
        mut self,
        name: &str,
        responses: Vec<Result<String, HttpError>>,
    ) -> Canned {
        let example = recorded(name);
        let key = format!("{} {}", example.method, example.path);
        self.answers
            .retain(|each| !(each.key == key && each.request == example.request_body));
        self.answers.push(Answer {
            key,
            request: example.request_body,
            responses: RefCell::new(responses.into()),
        });
        self
    }

    /// What was asked, in order: `GET /tip`, `POST /tx_info`.
    pub fn seen(&self) -> Vec<String> {
        self.seen.borrow().clone()
    }

    fn answer(&self, key: String, body: Option<&str>) -> Result<String, HttpError> {
        self.seen.borrow_mut().push(key.clone());
        let sent: Option<Value> = body.map(|body| serde_json::from_str(body).unwrap());
        let mut same_path = self
            .answers
            .iter()
            .filter(|each| each.key == key)
            .peekable();
        if same_path.peek().is_none() {
            return Err(HttpError(format!("no recorded answer to {key}")));
        }
        let Some(answer) = same_path.find(|each| each.request == sent) else {
            return Err(HttpError(format!(
                "{key} was asked with {sent:?}, which no recorded request is"
            )));
        };
        let mut responses = answer.responses.borrow_mut();
        if responses.len() > 1 {
            responses.pop_front().expect("a response")
        } else {
            responses.front().expect("a response").clone()
        }
    }
}

impl Http for Canned {
    fn get(&self, path: &str) -> Result<String, HttpError> {
        self.answer(format!("GET {path}"), None)
    }

    fn post(&self, path: &str, body: &str) -> Result<String, HttpError> {
        self.answer(format!("POST {path}"), Some(body))
    }
}

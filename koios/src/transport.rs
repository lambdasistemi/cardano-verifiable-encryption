//! The two requests the service answers: a GET and a POST of JSON.

use std::io::Read;
use std::time::Duration;

/// A request that did not give a complete answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpError(pub String);

/// What the service is asked through. The paths begin with `/` and follow the base address.
pub trait Http {
    fn get(&self, path: &str) -> Result<String, HttpError>;
    fn post(&self, path: &str, body: &str) -> Result<String, HttpError>;
}

/// The most bytes of one answer that are read: an answer of the service is never larger than a few
/// megabytes, and a longer one is not read to the end.
pub const MAXIMUM_ANSWER_BYTES: usize = 8 << 20;

/// HTTP over the network, with no credential of any kind.
pub struct Transport {
    pub base: String,
    pub timeout: Duration,
}

impl Transport {
    fn agent(&self) -> ureq::Agent {
        ureq::AgentBuilder::new().timeout(self.timeout).build()
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base.trim_end_matches('/'))
    }

    /// The whole answer of a request, or why there is none.
    fn read(&self, sent: Result<ureq::Response, ureq::Error>) -> Result<String, HttpError> {
        let response = match sent {
            Ok(response) => response,
            Err(ureq::Error::Status(code, _)) => return Err(HttpError(format!("HTTP {code}"))),
            Err(ureq::Error::Transport(transport)) => {
                return Err(HttpError(match transport.kind() {
                    ureq::ErrorKind::ConnectionFailed | ureq::ErrorKind::Dns => {
                        format!("cannot connect: {transport}")
                    }
                    _ => self.failure(&transport.to_string()),
                }));
            }
        };
        // Only a complete answer is an answer: the service says a page is partial by its status or by a
        // range that does not reach its total, and whole JSON in such a page is still a part of the answer.
        if response.status() != 200 {
            return Err(HttpError(if response.status() == 206 {
                "HTTP 206: the service sent a partial answer".to_string()
            } else {
                format!("HTTP {}: not a complete answer", response.status())
            }));
        }
        if let Some(range) = response.header("content-range") {
            if range_is_partial(range) {
                return Err(HttpError(format!(
                    "the range {range} does not reach its total: the service sent a partial answer"
                )));
            }
        }
        let mut bytes = Vec::new();
        response
            .into_reader()
            .take(MAXIMUM_ANSWER_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::UnexpectedEof => {
                    HttpError("the answer ended before its declared length".to_string())
                }
                _ => HttpError(self.failure(&error.to_string())),
            })?;
        if bytes.len() > MAXIMUM_ANSWER_BYTES {
            return Err(HttpError(format!(
                "the answer is larger than {MAXIMUM_ANSWER_BYTES} bytes"
            )));
        }
        String::from_utf8(bytes).map_err(|_| HttpError("the answer is not text".to_string()))
    }

    /// A failure while the service was asked or answering: a timeout is said as one.
    fn failure(&self, reason: &str) -> String {
        if reason.contains("timed out") || reason.contains("WouldBlock") {
            format!("no answer within {:?}", self.timeout)
        } else {
            format!("the request failed: {reason}")
        }
    }
}

/// Whether a `Content-Range` of the form `first-last/total` is a part of an answer: it starts after the
/// first entry, whatever its total, or it has a total that it does not end at. A range with no total
/// (`0-0/*`, which the service writes on every answer), the range of an empty answer (`*/*`) and a
/// header that is not a range claim nothing more.
fn range_is_partial(range: &str) -> bool {
    let Some((span, total)) = range.split_once('/') else {
        return false;
    };
    let Some((first, last)) = span
        .split_once('-')
        .and_then(|(first, last)| Some((first.parse::<u64>().ok()?, last.parse::<u64>().ok()?)))
    else {
        return false;
    };
    first != 0 || total.parse::<u64>().is_ok_and(|total| last + 1 != total)
}

impl Http for Transport {
    fn get(&self, path: &str) -> Result<String, HttpError> {
        self.read(
            self.agent()
                .get(&self.url(path))
                .set("accept", "application/json")
                .call(),
        )
    }

    fn post(&self, path: &str, body: &str) -> Result<String, HttpError> {
        self.read(
            self.agent()
                .post(&self.url(path))
                .set("accept", "application/json")
                .set("content-type", "application/json")
                .send_string(body),
        )
    }
}

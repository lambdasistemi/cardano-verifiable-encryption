//! The requests through the network: what is sent, and that an answer that is not whole is an error.

#[path = "support/server.rs"]
mod server;

use server::{nothing_listens, Reply, Server};
use std::time::Duration;
use verifiable_encryption_koios::{Http, Transport};

fn transport(base: &str) -> Transport {
    Transport {
        base: base.to_string(),
        timeout: Duration::from_secs(2),
    }
}

#[test]
fn a_get_asks_the_path_after_the_base_and_returns_the_body() {
    let server = Server::answering(vec![Reply::Body("[1,2]".to_string())]);
    let body = transport(&server.base).get("/tip?limit=1").unwrap();
    assert_eq!(body, "[1,2]");
    let seen = server.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].request_line, "GET /api/v1/tip?limit=1 HTTP/1.1");
}

#[test]
fn a_post_sends_the_json_it_is_given() {
    let server = Server::answering(vec![Reply::Body("[]".to_string())]);
    let body = transport(&server.base)
        .post("/tx_info", r#"{"_tx_hashes":["ab"]}"#)
        .unwrap();
    assert_eq!(body, "[]");
    let seen = &server.seen()[0];
    assert_eq!(seen.request_line, "POST /api/v1/tx_info HTTP/1.1");
    assert_eq!(seen.body, r#"{"_tx_hashes":["ab"]}"#);
    assert!(
        seen.headers
            .iter()
            .any(|(name, value)| name == "content-type" && value.starts_with("application/json")),
        "{:?}",
        seen.headers
    );
}

#[test]
fn no_credential_of_any_kind_is_sent() {
    let server = Server::answering(vec![
        Reply::Body("[]".to_string()),
        Reply::Body("[]".to_string()),
    ]);
    let transport = transport(&server.base);
    transport.get("/genesis").unwrap();
    transport.post("/utxo_info", "{}").unwrap();
    for request in server.seen() {
        let names: Vec<&str> = request
            .headers
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        for credential in ["authorization", "apikey", "api-key", "x-api-key", "cookie"] {
            assert!(!names.contains(&credential), "{credential} in {names:?}");
        }
    }
}

#[test]
fn a_status_that_is_not_a_success_is_an_error_naming_it() {
    for status in [404, 429, 500, 503] {
        let server = Server::answering(vec![Reply::Status(status, "no".to_string())]);
        let error = transport(&server.base).get("/tip").expect_err("an error");
        assert!(
            error.0.contains(&status.to_string()),
            "{status}: {}",
            error.0
        );
    }
}

#[test]
fn a_service_nobody_listens_at_is_an_error() {
    let error = transport(&nothing_listens())
        .get("/tip")
        .expect_err("an error");
    assert!(error.0.starts_with("cannot connect"), "{}", error.0);
}

#[test]
fn a_body_that_ends_before_its_declared_length_is_an_error_and_not_a_shorter_answer() {
    let server = Server::answering(vec![Reply::Cut {
        declared: 100,
        sent: r#"[{"hash":"ab"#.to_string(),
    }]);
    let error = transport(&server.base).get("/tip").expect_err("an error");
    assert!(
        error.0.contains("ended before its declared length"),
        "{}",
        error.0
    );
}

#[test]
fn a_service_that_does_not_answer_in_time_is_an_error() {
    let server = Server::answering(vec![Reply::Silent(Duration::from_secs(3))]);
    let short = Transport {
        base: server.base.clone(),
        timeout: Duration::from_millis(300),
    };
    let started = std::time::Instant::now();
    let error = short.get("/tip").expect_err("an error");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert!(error.0.starts_with("no answer within"), "{}", error.0);
}

#[test]
fn an_answer_larger_than_the_limit_is_an_error() {
    let large = "x".repeat(verifiable_encryption_koios::transport::MAXIMUM_ANSWER_BYTES + 1);
    let server = Server::answering(vec![Reply::Body(large)]);
    let error = transport(&server.base).get("/tip").expect_err("an error");
    assert!(error.0.contains("larger"), "{}", error.0);
}

fn raw(status: u16, headers: &[(&str, &str)], body: &str) -> Reply {
    Reply::Raw {
        status,
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
        body: body.to_string(),
    }
}

#[test]
fn a_partial_answer_that_is_whole_json_is_an_error_and_not_a_complete_page() {
    let partial: Vec<(&str, Reply)> = vec![
        ("a 206 status", raw(206, &[], "[]")),
        (
            "a range that starts after the first entry",
            raw(
                200,
                &[("content-range", "9-24/25")],
                "[9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24]",
            ),
        ),
        (
            "a range that starts after the first entry, whatever its total",
            raw(200, &[("content-range", "9-9/*")], "[9]"),
        ),
        (
            "a range that goes beyond its total",
            raw(200, &[("content-range", "0-30/25")], "[1]"),
        ),
        (
            "a range that does not reach the total",
            raw(
                200,
                &[("content-range", "0-9/25")],
                "[1,2,3,4,5,6,7,8,9,10]",
            ),
        ),
    ];
    for (what, reply) in partial {
        let server = Server::answering(vec![reply]);
        let error = transport(&server.base).get("/tip").expect_err(what);
        assert!(error.0.contains("partial"), "{what}: {}", error.0);
    }
}

#[test]
fn a_range_the_service_does_not_total_and_one_that_covers_the_total_are_whole_answers() {
    // The service writes `0-0/*` on every answer: no total is claimed, and nothing is partial.
    let server = Server::answering(vec![
        raw(200, &[("content-range", "0-0/*")], "[1,2]"),
        raw(200, &[("content-range", "0-1/2")], "[1,2]"),
        raw(200, &[("content-range", "*/*")], "[]"),
    ]);
    let transport = transport(&server.base);
    assert_eq!(transport.get("/tip").unwrap(), "[1,2]");
    assert_eq!(transport.get("/tip").unwrap(), "[1,2]");
    assert_eq!(
        transport.get("/tip").unwrap(),
        "[]",
        "an empty answer has no range"
    );
}

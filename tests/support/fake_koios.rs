// Each test binary that includes this module uses part of it.
#![allow(dead_code)]

//! A service on a port of this machine that answers as the test says, and keeps what it was asked. It
//! stands in for Koios in the tests of the commands; the live test reads no Koios.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Seen {
    pub request_line: String,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

pub enum Reply {
    Body(String),
    Status(u16, String),
    /// This status and these headers, with this body.
    Raw {
        status: u16,
        headers: Vec<(String, String)>,
        body: String,
    },
    /// A body declared longer than what is sent before the connection closes.
    Cut {
        declared: usize,
        sent: String,
    },
}

pub struct FakeKoios {
    pub base: String,
    seen: Arc<Mutex<Vec<Seen>>>,
    stop: Arc<AtomicBool>,
}

impl FakeKoios {
    pub fn answering(answer: impl Fn(&Seen) -> Reply + Send + 'static) -> FakeKoios {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}/api/v1", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (record, halt) = (Arc::clone(&seen), Arc::clone(&stop));
        thread::spawn(move || {
            while !halt.load(Ordering::SeqCst) {
                let Ok((stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                stream.set_nonblocking(false).unwrap();
                handle(stream, &answer, &record);
            }
        });
        FakeKoios { base, seen, stop }
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    /// The paths asked, as `GET /genesis`, in order.
    pub fn asked(&self) -> Vec<String> {
        self.seen()
            .iter()
            .map(|seen| {
                let mut words = seen.request_line.split(' ');
                let method = words.next().unwrap_or_default();
                let path = words.next().unwrap_or_default();
                let path = path.strip_prefix("/api/v1").unwrap_or(path);
                format!("{method} {}", path.split('?').next().unwrap_or(path))
            })
            .collect()
    }
}

impl Drop for FakeKoios {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn handle(stream: TcpStream, answer: &impl Fn(&Seen) -> Reply, record: &Mutex<Vec<Seen>>) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
        return;
    }
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let line = line.trim_end().to_string();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    reader.read_exact(&mut body).unwrap();
    let seen = Seen {
        request_line: request_line.trim_end().to_string(),
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    };
    let reply = answer(&seen);
    record.lock().unwrap().push(seen);
    let mut stream = stream;
    match reply {
        Reply::Body(text) => respond(&mut stream, 200, &text),
        Reply::Status(code, text) => respond(&mut stream, code, &text),
        Reply::Raw {
            status,
            headers,
            body,
        } => {
            let extra: String = headers
                .iter()
                .map(|(name, value)| format!("{name}: {value}\r\n"))
                .collect();
            let _ = write!(
                stream,
                "HTTP/1.1 {status} Reason\r\ncontent-type: application/json\r\n{extra}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
        }
        Reply::Cut { declared, sent } => {
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {declared}\r\nconnection: close\r\n\r\n{sent}"
            );
        }
    }
}

fn respond(stream: &mut TcpStream, code: u16, text: &str) {
    let _ = write!(
        stream,
        "HTTP/1.1 {code} Reason\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
        text.len()
    );
}

/// An address on this machine that nothing listens on.
pub fn nothing_listens() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}/api/v1", listener.local_addr().unwrap());
    drop(listener);
    base
}

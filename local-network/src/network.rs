//! One node of a local network and the controls the test uses.
//!
//! The node starts as a block producer that does not forge. A step of the test moves the
//! credentials of the producer into place and signals the node to read them, which makes it forge
//! the block of the slot it is in and one more in each slot after; the step moves the credentials
//! away and signals again as soon as the log of the node holds the block it asked for. The step
//! begins early in a slot, so that the next slot is most of a slot away from the moment it ends.

use std::fs::{self, OpenOptions};
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use thiserror::Error;

use crate::clock::SlotClock;
use crate::genesis::{byron_with_start, shelley_with_start};
pub use crate::node_log::AdoptedBlock;
use crate::node_log::{adopted_blocks, forging_switches};

/// The slot of the pinned genesis, in milliseconds.
const SLOT_MS: u64 = 2_000;
/// A step starts this far into a slot: a tenth of it.
const STEP_PHASE_MS: u64 = SLOT_MS / 10;
/// The longest the test waits for a line of the log of the node.
const LOG_WAIT: Duration = Duration::from_secs(60);
/// The longest a Unix socket path may be, less a margin.
const SOCKET_PATH_LIMIT: usize = 100;
const CREDENTIALS: [&str; 3] = [
    "delegate1.kes.skey",
    "delegate1.vrf.skey",
    "delegate1.opcert",
];

/// What the network needs from outside.
#[derive(Debug, Clone)]
pub struct NetworkConfig {
    /// The `cardano-node` program.
    pub node: PathBuf,
    /// The pinned genesis directory.
    pub genesis: PathBuf,
    /// A directory that exists, is empty and is this network's alone.
    pub directory: PathBuf,
}

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("{0}")]
    Refused(String),
    #[error("{0}: {1}")]
    Io(String, io::Error),
    #[error("gave up waiting for {0}")]
    Timeout(String),
}

fn io_error(what: impl Into<String>) -> impl FnOnce(io::Error) -> NetworkError {
    let what = what.into();
    move |error| NetworkError::Io(what, error)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_millis() as u64
}

/// A running node.
pub struct LocalNetwork {
    directory: PathBuf,
    node: PathBuf,
    child: Option<Child>,
    clock: SlotClock,
    /// Whether the credentials of the producer are in the place the node reads them from.
    credentials_in_place: bool,
}

impl LocalNetwork {
    /// Copies the genesis into the directory with the start time of this run, and starts the node
    /// on it, not forging.
    pub fn start(config: &NetworkConfig) -> Result<Self, NetworkError> {
        let directory = fs::canonicalize(&config.directory).map_err(io_error(format!(
            "the directory {}",
            config.directory.display()
        )))?;
        let socket = directory.join("node.sock");
        if socket.as_os_str().len() >= SOCKET_PATH_LIMIT {
            return Err(NetworkError::Refused(format!(
                "the socket path {} is too long for a Unix socket",
                socket.display()
            )));
        }
        let start_s = now_ms() / 1_000;
        copy_genesis(&config.genesis, &directory, start_s)?;
        for sub in ["db", "held"] {
            fs::create_dir(directory.join(sub)).map_err(io_error(format!("creating {sub}")))?;
        }
        let mut network = LocalNetwork {
            directory,
            node: config.node.clone(),
            child: None,
            clock: SlotClock {
                start_ms: start_s * 1_000,
                slot_ms: SLOT_MS,
            },
            credentials_in_place: true,
        };
        network.spawn_node()?;
        Ok(network)
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn socket(&self) -> PathBuf {
        self.directory.join("node.sock")
    }

    pub fn node_process_id(&self) -> u32 {
        self.child.as_ref().map_or(0, Child::id)
    }

    fn log_path(&self) -> PathBuf {
        self.directory.join("node.log")
    }

    fn read_log(&self) -> Result<String, NetworkError> {
        fs::read_to_string(self.log_path()).map_err(io_error("reading the log of the node"))
    }

    /// Starts the node process and waits until it has read its credentials, installed its signal
    /// handler and opened its socket.
    fn spawn_node(&mut self) -> Result<(), NetworkError> {
        let switches_before = forging_switches(&self.read_log().unwrap_or_default());
        let log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.log_path())
            .map_err(io_error("opening the log of the node"))?;
        let keys = self.directory.join("delegate-keys");
        let child = Command::new(&self.node)
            .current_dir(&self.directory)
            .arg("run")
            .arg("--config")
            .arg(self.directory.join("node-config.json"))
            .arg("--topology")
            .arg(self.directory.join("topology.json"))
            .arg("--database-path")
            .arg(self.directory.join("db"))
            .arg("--socket-path")
            .arg(self.socket())
            .arg("--shelley-kes-key")
            .arg(keys.join(CREDENTIALS[0]))
            .arg("--shelley-vrf-key")
            .arg(keys.join(CREDENTIALS[1]))
            .arg("--shelley-operational-certificate")
            .arg(keys.join(CREDENTIALS[2]))
            .arg("--start-as-non-producing-node")
            .stdin(Stdio::null())
            .stdout(log.try_clone().map_err(io_error("the log of the node"))?)
            .stderr(log)
            .spawn()
            .map_err(io_error(format!("starting {}", self.node.display())))?;
        self.child = Some(child);
        let socket = self.socket();
        // The node writes the line that says it does not forge once its signal handler is
        // installed; a signal sent before would end the process.
        self.wait_for("the node to start without forging", |log| {
            forging_switches(log).1 > switches_before.1 && socket.exists()
        })
    }

    /// Waits until the log of the node satisfies `ready`, failing when the node ends or the wait
    /// is over.
    fn wait_for(&mut self, what: &str, ready: impl Fn(&str) -> bool) -> Result<(), NetworkError> {
        let deadline = Instant::now() + LOG_WAIT;
        loop {
            if ready(&self.read_log().unwrap_or_default()) {
                return Ok(());
            }
            if let Some(child) = self.child.as_mut() {
                if let Some(status) = child.try_wait().map_err(io_error("the node process"))? {
                    return Err(NetworkError::Refused(format!(
                        "the node ended ({status}) while the test waited for {what}; its log:\n{}",
                        tail(&self.read_log().unwrap_or_default())
                    )));
                }
            }
            if Instant::now() >= deadline {
                return Err(NetworkError::Timeout(what.to_string()));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn signal(&self, name: &str) -> Result<(), NetworkError> {
        let status = Command::new("kill")
            .arg(format!("-{name}"))
            .arg(self.node_process_id().to_string())
            .status()
            .map_err(io_error("running kill"))?;
        if status.success() {
            Ok(())
        } else {
            Err(NetworkError::Refused(format!(
                "kill -{name} failed: {status}"
            )))
        }
    }

    /// Moves the credentials to where the node reads them (`in_place`) or away from there, and
    /// tells the node to read them again.
    fn switch_forging(&mut self, in_place: bool) -> Result<(), NetworkError> {
        let keys = self.directory.join("delegate-keys");
        let held = self.directory.join("held");
        if in_place != self.credentials_in_place {
            let (from, to) = if in_place {
                (&held, &keys)
            } else {
                (&keys, &held)
            };
            for name in CREDENTIALS {
                fs::rename(from.join(name), to.join(name))
                    .map_err(io_error(format!("moving {name}")))?;
            }
            self.credentials_in_place = in_place;
        }
        self.signal("HUP")
    }

    /// Lets the node forge exactly one block and returns it.
    ///
    /// Waits for a point a tenth into a slot after the last block's slot, enables forging, waits
    /// for the log to hold one more adopted block, and disables forging.
    pub fn produce_block(&mut self) -> Result<AdoptedBlock, NetworkError> {
        let before = adopted_blocks(&self.read_log()?);
        std::thread::sleep(Duration::from_millis(
            self.clock.wait_until_phase(now_ms(), STEP_PHASE_MS),
        ));
        let slot = self.clock.slot_at(now_ms()).ok_or_else(|| {
            NetworkError::Refused("the genesis start time is in the future".to_string())
        })?;
        if before.last().is_some_and(|last| last.slot >= slot) {
            return Err(NetworkError::Refused(format!(
                "slot {slot} already holds a block (slot {} is the last)",
                before.last().map_or(0, |last| last.slot)
            )));
        }
        let disabled_before = forging_switches(&self.read_log()?).1;
        self.switch_forging(true)?;
        let expected = before.len() + 1;
        self.wait_for("the node to adopt the block it was asked for", |log| {
            adopted_blocks(log).len() >= expected
        })?;
        self.switch_forging(false)?;
        self.wait_for("the node to stop forging", |log| {
            forging_switches(log).1 > disabled_before
        })?;
        let after = adopted_blocks(&self.read_log()?);
        if after.len() != expected {
            return Err(NetworkError::Refused(format!(
                "the step asked for one block and the log of the node holds {} more",
                after.len() - before.len()
            )));
        }
        Ok(after.last().expect("a block was adopted").clone())
    }

    /// Whether the log of the node says that forging is off now: the node starts with forging off
    /// and every enabling is followed by a disabling.
    pub fn forging_is_off(&self) -> Result<bool, NetworkError> {
        let (enabled, disabled) = forging_switches(&self.read_log()?);
        Ok(disabled > enabled)
    }

    /// Every block the node adopted since it started with this directory, from its own log.
    pub fn adopted_blocks(&self) -> Result<Vec<AdoptedBlock>, NetworkError> {
        Ok(adopted_blocks(&self.read_log()?))
    }

    /// Stops the node, removes its volatile database, which holds every block while the chain is
    /// shorter than the security parameter, and starts it again on what is left.
    pub fn restart_with_empty_volatile_database(&mut self) -> Result<(), NetworkError> {
        self.stop_node(true)?;
        fs::remove_dir_all(self.directory.join("db").join("volatile"))
            .map_err(io_error("removing the volatile database"))?;
        let _ = fs::remove_file(self.socket());
        if !self.credentials_in_place {
            self.switch_credentials_back()?;
        }
        self.spawn_node()
    }

    fn switch_credentials_back(&mut self) -> Result<(), NetworkError> {
        let keys = self.directory.join("delegate-keys");
        let held = self.directory.join("held");
        for name in CREDENTIALS {
            fs::rename(held.join(name), keys.join(name))
                .map_err(io_error(format!("moving {name}")))?;
        }
        self.credentials_in_place = true;
        Ok(())
    }

    /// Ends the node process: asks it to stop and waits for it, then forces it. `clean` asks for
    /// the polite stop first and fails when the node does not end in time.
    fn stop_node(&mut self, clean: bool) -> Result<(), NetworkError> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        if clean {
            let _ = Command::new("kill")
                .arg("-TERM")
                .arg(child.id().to_string())
                .status();
            let deadline = Instant::now() + LOG_WAIT;
            while child
                .try_wait()
                .map_err(io_error("the node process"))?
                .is_none()
            {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(NetworkError::Timeout("the node to stop".to_string()));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            return Ok(());
        }
        let _ = child.kill();
        let _ = child.wait();
        Ok(())
    }

    /// Stops the node.
    pub fn stop(&mut self) {
        let _ = self.stop_node(false);
    }
}

impl Drop for LocalNetwork {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The last lines of a log, for a message.
fn tail(log: &str) -> String {
    let lines: Vec<&str> = log.lines().collect();
    lines[lines.len().saturating_sub(15)..].join("\n")
}

/// Copies the pinned genesis into `directory`, with the start time of this run written into the
/// two files that hold it, and makes the credentials readable by their owner alone, which the node
/// requires.
fn copy_genesis(source: &Path, directory: &Path, start_s: u64) -> Result<(), NetworkError> {
    for entry in fs::read_dir(source).map_err(io_error("reading the genesis directory"))? {
        let entry = entry.map_err(io_error("reading the genesis directory"))?;
        let name = entry.file_name();
        let target = directory.join(&name);
        if entry
            .file_type()
            .map_err(io_error("reading the genesis directory"))?
            .is_dir()
        {
            fs::create_dir(&target).map_err(io_error("creating a genesis subdirectory"))?;
            copy_genesis(&entry.path(), &target, start_s)?;
            continue;
        }
        let content = fs::read(entry.path()).map_err(io_error("reading a genesis file"))?;
        let content = match name.to_string_lossy().as_ref() {
            "shelley-genesis.json" => shelley_with_start(&text(&content)?, start_s).into_bytes(),
            "byron-genesis.json" => byron_with_start(&text(&content)?, start_s).into_bytes(),
            _ => content,
        };
        fs::write(&target, content).map_err(io_error("writing a genesis file"))?;
        let mode = if CREDENTIALS.iter().any(|credential| name == **credential) {
            0o400
        } else {
            0o644
        };
        fs::set_permissions(&target, fs::Permissions::from_mode(mode))
            .map_err(io_error("setting a file mode"))?;
    }
    Ok(())
}

fn text(bytes: &[u8]) -> Result<String, NetworkError> {
    String::from_utf8(bytes.to_vec())
        .map_err(|_| NetworkError::Refused("a genesis file is not text".to_string()))
}

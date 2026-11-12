//! Peer-to-peer transport: a TCP mesh carrying length-prefixed bincode [`Message`]s.
//!
//! Every node listens on its P2P address and keeps an outgoing connection to each configured peer
//! (reconnecting with backoff). Connections are symmetric once open; duplicate connections between
//! two nodes are harmless because every message is idempotent. One reader and one writer thread
//! per connection; the node's core thread sees only [`NetEvent`]s.

use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::types::Message;

/// Largest frame accepted from a peer.
pub const MAX_FRAME: usize = 16 << 20;
/// Frames queued for a slow peer before it is disconnected.
const MAX_QUEUED: usize = 4_096;

pub type ConnId = u64;

pub enum NetEvent {
    Connected { conn: ConnId, peer: SocketAddr, out: PeerSender },
    Message { conn: ConnId, msg: Message },
    Disconnected { conn: ConnId },
}

/// Sending half of a connection. Dropping the last one closes it.
#[derive(Clone)]
pub struct PeerSender {
    tx: mpsc::SyncSender<Arc<Vec<u8>>>,
}

impl PeerSender {
    /// Queues an encoded frame; `false` if the peer is gone or too slow.
    pub fn send(&self, frame: Arc<Vec<u8>>) -> bool {
        self.tx.try_send(frame).is_ok()
    }
}

/// Where connection events go; returns `false` once the node has stopped.
pub type Sink = Arc<dyn Fn(NetEvent) -> bool + Send + Sync>;

pub fn encode(msg: &Message) -> Arc<Vec<u8>> {
    let body = bincode::serialize(msg).expect("in-memory encoding cannot fail");
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    Arc::new(frame)
}

fn read_frame(r: &mut impl Read) -> io::Result<Message> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    bincode::deserialize(&body).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

pub struct Network {
    next: Arc<AtomicU64>,
    events: Sink,
    stop: Arc<AtomicBool>,
    addr: Option<SocketAddr>,
    accept: std::sync::Mutex<Option<thread::JoinHandle<()>>>,
}

impl Network {
    /// Starts accepting on `listener` and dialing `peers`; events go to `events`.
    pub fn start(listener: TcpListener, peers: Vec<SocketAddr>, events: Sink) -> Self {
        let addr = listener.local_addr().ok();
        let mut net = Self {
            next: Arc::new(AtomicU64::new(1)),
            events,
            stop: Arc::new(AtomicBool::new(false)),
            addr,
            accept: std::sync::Mutex::new(None),
        };
        let (next, ev, stop) = (net.next.clone(), net.events.clone(), net.stop.clone());
        let accept = thread::Builder::new()
            .name("p2p-accept".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    if let Ok(s) = stream {
                        let peer = s.peer_addr().unwrap_or_else(|_| ([0, 0, 0, 0], 0).into());
                        let _ = run_conn(s, peer, &next, &ev, &stop);
                    }
                }
            })
            .expect("spawn accept thread");
        net.accept = std::sync::Mutex::new(Some(accept));
        for peer in peers {
            let (next, ev, stop) = (net.next.clone(), net.events.clone(), net.stop.clone());
            thread::Builder::new()
                .name(format!("p2p-dial-{peer}"))
                .spawn(move || dial_loop(peer, next, ev, stop))
                .expect("spawn dial thread");
        }
        net
    }

    /// Stops accepting and dialing and releases the listening socket before returning.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(addr) = self.addr {
            // Wake the accept loop so that it sees the flag.
            let _ = TcpStream::connect_timeout(&addr, Duration::from_secs(1));
        }
        if let Some(j) = self.accept.lock().ok().and_then(|mut j| j.take()) {
            let _ = j.join();
        }
    }
}

fn dial_loop(peer: SocketAddr, next: Arc<AtomicU64>, events: Sink, stop: Arc<AtomicBool>) {
    let mut backoff = Duration::from_millis(100);
    while !stop.load(Ordering::Relaxed) {
        if let Ok(s) = TcpStream::connect_timeout(&peer, Duration::from_secs(2)) {
            backoff = Duration::from_millis(100);
            match run_conn(s, peer, &next, &events, &stop) {
                // Wait for the connection to end before redialing.
                Ok(done) => {
                    let _ = done.recv();
                }
                Err(_) => {}
            }
        }
        thread::sleep(backoff);
        backoff = (backoff * 2).min(Duration::from_secs(5));
    }
}

/// Spawns the reader and writer of a connection. The returned receiver yields once it is closed.
fn run_conn(
    stream: TcpStream,
    peer: SocketAddr,
    next: &AtomicU64,
    events: &Sink,
    stop: &Arc<AtomicBool>,
) -> io::Result<Receiver<()>> {
    stream.set_nodelay(true)?;
    let conn = next.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::sync_channel::<Arc<Vec<u8>>>(MAX_QUEUED);
    let (done_tx, done_rx) = mpsc::channel();
    let write_half = stream.try_clone()?;
    thread::Builder::new().name(format!("p2p-w{conn}")).spawn(move || {
        let mut w = BufWriter::new(write_half);
        while let Ok(frame) = rx.recv() {
            if w.write_all(&frame).is_err() {
                break;
            }
            // Flush when nothing else is queued.
            if let Ok(more) = rx.try_recv() {
                if w.write_all(&more).is_err() {
                    break;
                }
            }
            if w.flush().is_err() {
                break;
            }
        }
        if let Ok(s) = w.into_inner() {
            let _ = s.shutdown(Shutdown::Both);
        }
    })?;
    if !events(NetEvent::Connected { conn, peer, out: PeerSender { tx } }) {
        return Err(io::Error::other("node stopped"));
    }
    let events = events.clone();
    let stop = stop.clone();
    thread::Builder::new().name(format!("p2p-r{conn}")).spawn(move || {
        let mut r = BufReader::new(stream);
        while !stop.load(Ordering::Relaxed) {
            match read_frame(&mut r) {
                Ok(msg) => {
                    if !events(NetEvent::Message { conn, msg }) {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = r.get_ref().shutdown(Shutdown::Both);
        events(NetEvent::Disconnected { conn });
        let _ = done_tx.send(());
    })?;
    Ok(done_rx)
}

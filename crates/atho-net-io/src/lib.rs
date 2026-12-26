//! Bounded socket I/O shared by full nodes and lean clients. No wire/consensus
//! policy, keys, wallet state, logging, database or async runtime is included.
#![forbid(unsafe_code)]
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

pub const IO_POLL: Duration = Duration::from_millis(100);

#[derive(Clone)]
pub struct IoControl(Arc<Control>);
struct Control {
    deadline: Instant,
    cancelled: AtomicBool,
    socket: Mutex<Option<TcpStream>>,
}
impl IoControl {
    pub fn new(budget: Duration) -> Self {
        Self(Arc::new(Control {
            deadline: Instant::now() + budget,
            cancelled: AtomicBool::new(false),
            socket: Mutex::new(None),
        }))
    }
    pub fn check(&self) -> io::Result<Duration> {
        if self.0.cancelled.load(Ordering::Acquire) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        let left = self.0.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "operation deadline exceeded",
            ));
        }
        Ok(left)
    }
    pub fn attach(&self, socket: &TcpStream) -> io::Result<()> {
        self.check()?;
        let mut slot = self
            .0
            .socket
            .lock()
            .map_err(|_| io::Error::other("socket control unavailable"))?;
        *slot = Some(socket.try_clone()?);
        // Cancellation may have raced the first check before this lock.
        if self.0.cancelled.load(Ordering::Acquire) {
            if let Some(socket) = slot.as_ref() {
                let _ = socket.shutdown(Shutdown::Both);
            }
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "operation cancelled",
            ));
        }
        Ok(())
    }
    /// Release cancellation ownership before transferring a completed socket.
    pub fn detach(&self) -> io::Result<()> {
        let mut socket = self
            .0
            .socket
            .lock()
            .map_err(|_| io::Error::other("socket control unavailable"))?;
        *socket = None;
        Ok(())
    }
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::Release);
        if let Ok(slot) = self.0.socket.lock() {
            if let Some(socket) = slot.as_ref() {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }
    }
}

/// Every byte of a frame shares one absolute budget. Progress cannot renew it.
/// `idle` only permits returning false before any byte was consumed.
pub fn read_exact(
    socket: &mut TcpStream,
    out: &mut [u8],
    idle: bool,
    stall: Duration,
    control: &IoControl,
) -> io::Result<bool> {
    let mut at = 0;
    let mut progress = Instant::now();
    while at < out.len() {
        let left = control
            .check()?
            .min(stall.saturating_sub(progress.elapsed()));
        if left.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "frame stalled"));
        }
        socket.set_read_timeout(Some(left.min(IO_POLL)))?;
        match socket.read(&mut out[at..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "peer closed frame",
                ))
            }
            Ok(n) => {
                at += n;
                progress = Instant::now();
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                control.check()?;
                if at == 0 && idle {
                    return Ok(false);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                control.check()?;
            }
            Err(e) => return Err(e),
        }
    }
    control.check()?;
    Ok(true)
}

pub fn write_all(socket: &mut TcpStream, bytes: &[u8], control: &IoControl) -> io::Result<()> {
    let original = socket.write_timeout()?;
    let result = write_all_inner(socket, bytes, control);
    let restored = socket.set_write_timeout(original);
    result.and(restored)
}

fn write_all_inner(socket: &mut TcpStream, bytes: &[u8], control: &IoControl) -> io::Result<()> {
    let mut at = 0;
    while at < bytes.len() {
        socket.set_write_timeout(Some(control.check()?.min(IO_POLL)))?;
        match socket.write(&bytes[at..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "peer stopped reading",
                ))
            }
            Ok(n) => at += n,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                control.check()?;
            }
            Err(e) => return Err(e),
        }
    }
    control.check()?;
    Ok(())
}

/// OS DNS calls cannot portably be cancelled; cap them at two workers and stop
/// the caller waiting at its deadline. Numeric socket addresses need no worker.
pub fn resolve(target: &str, control: &IoControl) -> io::Result<Vec<SocketAddr>> {
    control.check()?;
    if let Ok(address) = target.parse::<SocketAddr>() {
        return Ok(vec![address]);
    }
    static ACTIVE: AtomicUsize = AtomicUsize::new(0);
    ACTIVE
        .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
            (n < 2).then_some(n + 1)
        })
        .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "resolver busy"))?;
    let (tx, rx) = mpsc::sync_channel(1);
    let target = target.to_owned();
    if let Err(error) = std::thread::Builder::new()
        .name("atho-dns".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            let result = target.to_socket_addrs().map(|rows| rows.take(8).collect());
            ACTIVE.fetch_sub(1, Ordering::Release);
            let _ = tx.send(result);
        })
    {
        ACTIVE.fetch_sub(1, Ordering::Release);
        return Err(error);
    }
    loop {
        match rx.recv_timeout(control.check()?.min(IO_POLL)) {
            Ok(result) => return result,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => return Err(io::Error::other("resolver unavailable")),
        }
    }
}

pub fn connect(target: &str, control: &IoControl) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::AddrNotAvailable, "no peer addresses");
    for address in resolve(target, control)? {
        // Retain the existing five-second TCP establishment allowance. Once
        // attached, cancel() shuts down the socket immediately; an in-progress
        // OS connect is bounded by this allowance and the remaining deadline.
        match TcpStream::connect_timeout(&address, control.check()?.min(Duration::from_secs(5))) {
            Ok(socket) => {
                control.attach(&socket)?;
                socket.set_nodelay(true)?;
                return Ok(socket);
            }
            Err(e) => last = e,
        }
    }
    control.check()?;
    Err(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let a = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (b, _) = listener.accept().unwrap();
        (a, b)
    }
    #[test]
    fn write_preserves_socket_policy_and_exact_bytes() {
        let (mut sender, mut receiver) = pair();
        let original = Some(Duration::from_secs(7));
        sender.set_write_timeout(original).unwrap();
        write_all(
            &mut sender,
            b"unchanged wire bytes",
            &IoControl::new(Duration::from_secs(1)),
        )
        .unwrap();
        assert_eq!(sender.write_timeout().unwrap(), original);
        let mut bytes = [0; 20];
        receiver.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"unchanged wire bytes");
    }
    #[test]
    fn expired_write_fails_without_mutating_socket_policy() {
        let (mut sender, _receiver) = pair();
        sender
            .set_write_timeout(Some(Duration::from_secs(7)))
            .unwrap();
        assert_eq!(
            write_all(&mut sender, b"x", &IoControl::new(Duration::ZERO))
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            sender.write_timeout().unwrap(),
            Some(Duration::from_secs(7))
        );
    }
    #[test]
    fn slow_reader_cannot_hold_a_write_past_its_absolute_budget() {
        let (mut sender, receiver) = pair();
        // Explicitly create backpressure instead of assuming the OS cannot
        // buffer this payload (Windows loopback can otherwise accept it all).
        socket2::SockRef::from(&sender)
            .set_send_buffer_size(4096)
            .unwrap();
        socket2::SockRef::from(&receiver)
            .set_recv_buffer_size(4096)
            .unwrap();
        // Observe actual backpressure before testing a blocking write. Buffer
        // size requests alone do not bound Windows loopback's initial queue.
        sender.set_nonblocking(true).unwrap();
        let bytes = [0u8; 64 * 1024];
        let prefill_started = Instant::now();
        let mut queued = 0usize;
        loop {
            assert!(prefill_started.elapsed() < Duration::from_secs(2));
            assert!(
                queued < 256 * 1024 * 1024,
                "socket never applied backpressure"
            );
            match sender.write(&bytes) {
                Ok(0) => panic!("test socket closed during prefill"),
                Ok(written) => queued += written,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("socket prefill failed: {error}"),
            }
        }
        sender.set_nonblocking(false).unwrap();
        let start = Instant::now();
        let control = IoControl::new(Duration::from_millis(100));
        // An in-flight ACK may free a little room after the prefill probe.
        // Keep the same absolute budget across any additional progress.
        let error = loop {
            if let Err(error) = write_all(&mut sender, &bytes, &control) {
                break error;
            }
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(2));
        assert_eq!(sender.write_timeout().unwrap(), None);
    }
    #[test]
    fn old_cancellation_cannot_close_a_transferred_socket() {
        let (mut sender, mut receiver) = pair();
        let old = IoControl::new(Duration::from_secs(1));
        old.attach(&sender).unwrap();
        old.detach().unwrap();
        let next = IoControl::new(Duration::from_secs(1));
        next.attach(&sender).unwrap();
        old.cancel();
        write_all(&mut sender, b"ok", &next).unwrap();
        let mut bytes = [0; 2];
        receiver.read_exact(&mut bytes).unwrap();
        assert_eq!(&bytes, b"ok");
    }
    #[test]
    fn partial_frame_cannot_renew_absolute_deadline() {
        let (mut a, mut b) = pair();
        let sender = std::thread::spawn(move || {
            for _ in 0..20 {
                if b.write_all(&[1]).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let control = IoControl::new(Duration::from_millis(100));
        let start = Instant::now();
        assert_eq!(
            read_exact(
                &mut a,
                &mut [0; 100],
                false,
                Duration::from_secs(2),
                &control
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::TimedOut
        );
        assert!(start.elapsed() < Duration::from_millis(700));
        drop(a);
        sender.join().unwrap();
    }
    #[test]
    fn cancellation_shuts_down_a_blocked_socket() {
        let (mut a, _b) = pair();
        let control = IoControl::new(Duration::from_secs(10));
        control.attach(&a).unwrap();
        let other = control.clone();
        let cancel = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            other.cancel();
        });
        let start = Instant::now();
        assert!(read_exact(
            &mut a,
            &mut [0; 10],
            false,
            Duration::from_secs(5),
            &control
        )
        .is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
        cancel.join().unwrap();
    }
    #[test]
    fn idle_and_midframe_eof_are_distinct() {
        let (mut a, b) = pair();
        let control = IoControl::new(Duration::from_secs(1));
        assert!(!read_exact(&mut a, &mut [0; 1], true, Duration::from_secs(1), &control).unwrap());
        drop(b);
        assert_eq!(
            read_exact(&mut a, &mut [0; 1], true, Duration::from_secs(1), &control)
                .unwrap_err()
                .kind(),
            io::ErrorKind::UnexpectedEof
        );
    }
    #[test]
    fn cancelled_control_cannot_attach_a_new_socket_or_resolve() {
        let (a, _) = pair();
        let control = IoControl::new(Duration::from_secs(1));
        control.cancel();
        assert!(control.attach(&a).is_err());
        assert!(resolve("127.0.0.1:1", &control).is_err());
    }
}

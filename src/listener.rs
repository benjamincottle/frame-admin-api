//! Keeping the listener alive, and noticing when it is not.
//!
//! tiny_http 0.12 has two failure modes this module covers:
//!
//! * Its accept loop ends for good when accepting a connection fails (out of
//!   file descriptors) or when it cannot start a thread for one. The process
//!   lives on with nothing listening, and Docker restarts a container that
//!   exits, not one that is unhealthy.
//! * Dropping a `Request` reads the rest of its body with no timeout, so a
//!   client that announces a body and never sends it parks a worker.

use crate::healthcheck;
use std::{
    io::{Cursor, Read},
    net::SocketAddr,
    process::exit,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
    time::Duration,
};
use tiny_http::{Request, Response, Server};

/// The watchdog probes the listener this often; this many failures in a row
/// make the process exit so that Docker restarts it.
const WATCHDOG_INTERVAL: Duration = Duration::from_secs(10);
const WATCHDOG_FAILURES_BEFORE_EXIT: u32 = 3;
/// Requests that declare a body are answered on throwaway threads; at most
/// this many run at once.
const MAX_DRAIN_THREADS: usize = 8;

/// Next request, or exit: tiny_http reports an error here once, after its
/// accept loop has already ended, and no request will ever follow it.
pub fn next_request(server: &Server) -> Request {
    match server.recv() {
        Ok(request) => request,
        Err(e) => {
            log::error!("Listener stopped accepting connections, exiting: {e}");
            exit(1);
        }
    }
}

/// Probe our own listener for the life of the process. tiny_http gives no
/// signal at all when its accept thread dies by panic.
pub fn watchdog(addr: SocketAddr) -> ! {
    let mut failures = 0;
    loop {
        thread::sleep(WATCHDOG_INTERVAL);
        match healthcheck::probe(addr) {
            Ok(()) => failures = 0,
            Err(e) => {
                failures += 1;
                log::error!(
                    "Watchdog probe failed ({failures}/{WATCHDOG_FAILURES_BEFORE_EXIT}): {e}"
                );
                if failures >= WATCHDOG_FAILURES_BEFORE_EXIT {
                    log::error!("Listener appears dead, exiting");
                    exit(1);
                }
            }
        }
    }
}

fn declares_body(request: &Request) -> bool {
    request.body_length().is_some_and(|n| n > 0)
        || request
            .headers()
            .iter()
            .any(|h| h.field.equiv("Transfer-Encoding"))
}

static DRAIN_THREADS: AtomicUsize = AtomicUsize::new(0);

/// Releases one `DRAIN_THREADS` slot when dropped.
struct DrainSlot;

impl Drop for DrainSlot {
    fn drop(&mut self) {
        DRAIN_THREADS.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Send the response. If the request announced a body, do it on a throwaway
/// thread, because that thread waits for the body once the response is out.
/// Beyond the cap, or if no thread can be started, it happens on this one.
///
/// A body the handler has read is not waited for again, so this costs a form
/// post nothing but a thread.
pub fn respond<R: Read>(request: Request, response: Response<R>) {
    if !declares_body(&request) {
        send(request, response);
        return;
    }
    let Some(response) = buffered(response) else {
        return;
    };
    let slot = DrainSlot;
    if DRAIN_THREADS.fetch_add(1, Ordering::SeqCst) >= MAX_DRAIN_THREADS {
        send(request, response);
        return;
    }
    let spawned = thread::Builder::new()
        .name("drain".to_string())
        .spawn(move || {
            let _slot = slot;
            send(request, response);
        });
    if let Err(e) = spawned {
        log::error!("Could not start a thread to answer a request: {e}");
    }
}

/// The response with its data in memory, so that another thread can send it.
fn buffered<R: Read>(response: Response<R>) -> Option<Response<Cursor<Vec<u8>>>> {
    let status = response.status_code();
    let headers = response.headers().to_vec();
    let mut data = Vec::new();
    if let Err(e) = response.into_reader().read_to_end(&mut data) {
        log::error!("could not read a response: {e}");
        return None;
    }
    let length = data.len();
    Some(Response::new(
        status,
        headers,
        Cursor::new(data),
        Some(length),
        None,
    ))
}

fn send<R: Read>(request: Request, response: Response<R>) {
    if let Err(e) = request.respond(response) {
        log::error!("Could not send response: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{Read, Write},
        net::TcpStream,
        sync::mpsc,
    };

    /// One worker must stay free while clients hold back the bodies they
    /// announced. On a plain `request.respond` this test times out.
    #[test]
    fn an_unsent_body_does_not_park_the_worker() {
        let server = Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for _ in 0..3 {
                respond(next_request(&server), Response::from_string("hi"));
            }
            tx.send(()).unwrap();
        });

        let mut stalled = Vec::new();
        for _ in 0..2 {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(b"POST /frame_admin HTTP/1.1\r\nHost: x\r\nContent-Length: 5000\r\n\r\n")
                .unwrap();
            stalled.push(s);
        }
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(b"GET /frame_admin HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut reply = String::new();
        s.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(stalled);
    }
}

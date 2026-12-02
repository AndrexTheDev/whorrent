//! Explicit consent and warning for the direct TCP search command.

use std::io::ErrorKind;
use std::net::TcpListener;
use std::process::Command;
use std::time::{Duration, Instant};

fn node() -> Command {
    Command::new(env!("CARGO_BIN_EXE_blackbox-node"))
}

#[test]
fn direct_search_without_consent_does_not_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a local observer listens");
    listener.set_nonblocking(true).expect("nonblocking accept");
    let second = TcpListener::bind("127.0.0.1:0").expect("another local observer listens");
    second.set_nonblocking(true).expect("nonblocking accept");
    let address = listener.local_addr().expect("the address").to_string();
    let second_address = second.local_addr().expect("the second address").to_string();
    // An absent or misspelled opt-in, or a flag used as an address, must
    // not result in a TCP connection, even if the shard is reachable.
    for extra in [
        vec![],
        vec!["--allow-direct-ip-exposur"],
        vec!["--shard", "--allow-direct-ip-exposure"],
        vec!["--allow-direct-ip-exposure", "--allow-direct-ip-exposure"],
    ] {
        let mut cmd = node();
        cmd.args(["search", "--shard", &address, "--shard", &second_address, "example"])
            .args(extra);
        let output = cmd.output().expect("the command starts");
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("--allow-direct-ip-exposure") || stderr.contains("--shard"), "{stderr}");
        for observer in [&listener, &second] {
            match observer.accept() {
                Err(error) if error.kind() == ErrorKind::WouldBlock => {}
                other => panic!("an unconsented search contacted a shard: {other:?}"),
            }
        }
    }
}

#[test]
fn consented_search_warns_and_attempts_direct_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a local shard listens");
    listener.set_nonblocking(true).expect("nonblocking accept");
    let address = listener.local_addr().expect("the address").to_string();
    // The client refuses two shards that reach the same operator, so the
    // second shard gets an address of its own. It is never contacted: the
    // incomplete first shard makes the search fail before that.
    let second_listener = TcpListener::bind("127.0.0.1:0").expect("a second shard address exists");
    let second_address = second_listener.local_addr().expect("the address").to_string();
    let shard = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    // A deliberately incomplete shard: closing it makes the
                    // client report a protocol/connection failure promptly.
                    drop(stream);
                    return true;
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => return false,
            }
        }
    });
    let output = node()
        .args([
            "search", "--allow-direct-ip-exposure", "--shard", &address,
            "--shard", &second_address, "example",
        ])
        .output()
        .expect("the node command starts");
    assert!(shard.join().expect("the observer finishes"), "the opted-in search did not reach the shard");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    drop(second_listener);
    let warning = stderr.find("direct TCP search exposes your source IP address")
        .expect("the warning is visible");
    let error = stderr.find("error:").expect("the connection failure is reported");
    assert!(warning < error, "warning must precede the connection error: {stderr}");
    assert!(stderr.contains("not an anonymous overlay search"));
}

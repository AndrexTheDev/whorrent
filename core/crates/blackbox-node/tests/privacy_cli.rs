//! User-visible warning for the direct TCP search command.

use std::process::Command;

#[test]
fn direct_search_warns_before_a_shard_connection_can_fail() {
    // Port zero cannot identify a listening TCP service. This stays local and
    // exercises the warning even when the first connection fails.
    let output = Command::new(env!("CARGO_BIN_EXE_blackbox-node"))
        .args(["search", "--shard", "127.0.0.1:0", "--shard", "127.0.0.1:0", "example"])
        .output()
        .expect("the node command starts");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    let warning = stderr.find("direct TCP search exposes your source IP address")
        .expect("the warning is visible");
    let error = stderr.find("error:").expect("the connection failure is reported");
    assert!(warning < error, "warning must precede the connection error: {stderr}");
    assert!(stderr.contains("not an anonymous overlay search"));
}

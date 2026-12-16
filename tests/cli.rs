//! End-to-end tests: run the `rustflow` binary on the sample captures.
use std::process::{Command, Output};

fn rustflow(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustflow"))
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("rustflow binary runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn session_table_and_summary_for_one_file() {
    let out = rustflow(&["-f", "samples/http.pcap", "--sessions"]);
    let text = stdout(&out);

    assert!(out.status.success());
    assert!(text.contains("192.168.1.10:51000"));
    assert!(text.contains("203.0.113.80:80"));
    assert!(text.contains("sessions        : 1"));
    assert!(text.contains("packets         : 9"));
    assert!(text.contains("bytes           : 644"));
}

#[test]
fn directory_mode_reads_pcap_and_pcapng() {
    let out = rustflow(&["-d", "samples", "-s"]);
    let text = stdout(&out);

    assert!(out.status.success());
    assert!(text.contains("files           : 2"));
    assert!(text.contains("sessions        : 5"));
    assert!(text.contains("packets         : 15"));
}

#[test]
fn packet_range_is_inclusive() {
    let out = rustflow(&["-f", "samples/http.pcap", "-p", "-r", "0", "2"]);
    let text = stdout(&out);

    assert!(out.status.success());
    assert!(text.contains("SYN ACK"));
    // Packets 0, 1 and 2 are shown; packet 3 (the HTTP request) is not.
    assert!(text.contains("| 2 "));
    assert!(!text.contains("| 3 "));
}

#[test]
fn range_requires_packets() {
    let out = rustflow(&["-f", "samples/http.pcap", "-r", "0", "2"]);
    assert!(!out.status.success());
}

#[test]
fn an_input_is_required() {
    let out = rustflow(&[]);
    assert!(!out.status.success());
}

#[test]
fn files_and_directory_are_mutually_exclusive() {
    let out = rustflow(&["-f", "samples/http.pcap", "-d", "samples"]);
    assert!(!out.status.success());
}

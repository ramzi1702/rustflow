# RustFlow

**Author:** ZERHOUNI Mohammed Ramzi  
**Class:** B3 SI RJ  
**Project:** RustFlow — PCAP Traffic Analyzer  

---

## Project Description

RustFlow is a command-line application written in Rust that analyzes network traffic from `.pcap` and `.pcapng` files.

The goal of the project is to read packet captures, extract useful network metadata, group packets into communication sessions, and display the results in readable terminal tables.

RustFlow focuses on traffic observation, packet inspection, and session-level statistics between clients and servers.

---

## Current Features

RustFlow currently supports:

- CLI input from one or more capture files
- CLI input from a directory containing capture files
- `.pcap` and `.pcapng` file support
- Raw packet reading
- Ethernet-based packet decoding
- Packet metadata extraction
- TCP, UDP, ICMPv4, ICMPv6, and ARP session grouping
- Packet table display
- Session table display
- Packet range display
- Per-file traffic summaries
- Global traffic summary

---

## Current Decoding Support

RustFlow can currently decode basic metadata from Ethernet-based captures.

Extracted packet metadata includes:

- Source and destination MAC addresses
- EtherType
- IPv4 source and destination addresses
- IPv6 source and destination addresses
- TCP source and destination ports
- TCP flags: SYN, ACK, FIN, RST
- UDP source and destination ports
- UDP payload length
- ICMPv4 and ICMPv6 identification
- Packet timestamp
- Captured packet length

---

## Current Session Grouping

RustFlow groups decoded packets into bidirectional network sessions.

Supported session types:

- TCP sessions
- UDP sessions
- ICMPv4 sessions
- ICMPv6 sessions
- ARP sessions

For TCP and UDP, sessions are grouped using:

```text
protocol + source IP + destination IP + source port + destination port
````

Sessions are normalized, meaning both directions are grouped into the same session.

Example:

```text
145.254.160.237:3372 -> 65.208.228.223:80
65.208.228.223:80 -> 145.254.160.237:3372
```

These two directions are considered part of the same session.

Other unsupported protocols may be ignored during session grouping.

---

## Displayed Statistics

RustFlow currently displays per-file and global summaries.

Available statistics include:

* Number of analyzed files
* Number of sessions
* Number of packets
* Total captured bytes
* Average packets per session
* Average bytes per session
* Session duration
* Bytes sent from endpoint A to endpoint B
* Bytes sent from endpoint B to endpoint A
* Average packet size per session

---

## Usage

Display help:

```bash
cargo run -- --help
```

Analyze one file and display sessions:

```bash
cargo run -- -f data/http.pcap --sessions
```

Analyze one file and display packets:

```bash
cargo run -- -f data/http.pcap --packets
```

Analyze one file and display both sessions and packets:

```bash
cargo run -- -f data/http.pcap --sessions --packets
```

Analyze a packet range:

```bash
cargo run -- -f data/http.pcap --packets --range 0 10
```

Analyze multiple files:

```bash
cargo run -- -f data/icmp.pcap -f data/http.pcap --sessions --packets --range 0 10
```

Analyze all supported captures inside a directory:

```bash
cargo run -- -d data --sessions
```

Short options can also be used:

```bash
cargo run -- -f data/http.pcap -s -p -r 0 10
```

---

## CLI Options

```text
-f, --files <PCAP_FILE>
    One or more PCAP files to analyze.
    Can be repeated.

-d, --directory <PCAP_FOLDER>
    Directory to scan for `.pcap` and `.pcapng` files.

-s, --sessions
    Show the session table.

-p, --packets
    Show the packet table.

-r, --range <FROM> <TO>
    Restrict packet display to an inclusive packet index range.
    Requires `--packets`.

-h, --help
    Print help.

-V, --version
    Print version.
```

---

## Example Output

Example command:

```bash
cargo run -- -f data/icmp.pcap -f data/http.pcap -s -p -r 0 10
```

This displays:

1. The sessions found in each file
2. The selected packet range
3. A per-file summary
4. A global summary

Example summary:

```text
── Global ──────────────────────────────
  files           : 2
  sessions        : 4
  packets         : 46
  bytes           : 28009
  avg pkt/session : 11.5
  avg B/session   : 7002.2
```

---

## Project Architecture

RustFlow is organized as a pipeline:

```text
CLI arguments
    ↓
Input discovery
    ↓
PCAP / PCAPNG reading
    ↓
Packet decoding
    ↓
Session building
    ↓
Statistics computation
    ↓
Terminal display
```

---

## Project Structure

```text
src/
├── cli.rs
├── error.rs
├── main.rs
├── pcap/
│   ├── discovery.rs
│   ├── parser.rs
│   ├── decoder.rs
│   ├── metadata.rs
│   ├── types.rs
│   └── mod.rs
├── session/
│   ├── builder.rs
│   ├── stats.rs
│   ├── types.rs
│   └── mod.rs
└── output/
    ├── display.rs
    ├── packet_tables.rs
    ├── session_table.rs
    └── mod.rs
```

---

## Module Overview

### `cli`

Defines the command-line interface using `clap`.

Responsibilities:

* Parse input files
* Parse directory input
* Parse display options
* Validate basic CLI constraints

### `pcap`

Handles capture input and decoding.

Responsibilities:

* Discover valid `.pcap` and `.pcapng` files
* Read capture files
* Store raw packets
* Decode packet metadata using `etherparse`

### `session`

Builds network sessions from decoded packets.

Responsibilities:

* Create session keys
* Normalize bidirectional sessions
* Store packets inside sessions
* Compute session statistics
* Compute per-file and global summaries

### `output`

Handles terminal display.

Responsibilities:

* Display packet tables
* Display session tables
* Display per-file summaries
* Display global summaries

---

## Dependencies

Main crates used:

* `clap` — CLI argument parsing
* `pcap-file` — reading `.pcap` and `.pcapng` files
* `etherparse` — packet decoding
* `tabled` — terminal tables
* `thiserror` — custom error definitions
* `anyhow` — general error handling
* `serde` / `serde_json` — future serialization support
* `csv` — future CSV export support
* `indicatif` — future progress bar support
* `indexmap` — ordered session grouping

---

## Generate Documentation

RustFlow uses Rustdoc comments in the source code.

Generate the documentation with:

```bash
cargo doc --no-deps --document-private-items
```

Generate and open the documentation:

```bash
cargo doc --no-deps --document-private-items --open
```

If a custom Rustdoc CSS file is available:

```bash
cargo doc --no-deps --document-private-items --open -- --extend-css docs/rustdoc/hide-impls.css
```

The generated documentation is located in:

```text
target/doc/rustflow/
```

The `target/` directory should not be committed.

---

## Development Workflow

The project follows a Git workflow based on separate branches and pull requests.

Branch roles:

* `master`: stable version
* `dev`: integration branch
* `feature/*`: feature branches
* `docs/*`: documentation branches

Examples of implemented branches:

```text
feature/cli-base
feature/input-discovery
feature/pcap-reader
feature/packet-decoding
feature/session-builder
feature/packet-table-output
docs/rustdoc-and-project-docs
```

Each feature is developed in a dedicated branch and merged into `dev` through a pull request.

---

## Current Limitations

RustFlow is still under development.

Current limitations:

* Packet decoding currently assumes Ethernet-based captures
* Unsupported protocols may be ignored during session grouping
* Error handling still contains some temporary `unwrap()` calls
* CSV export is not implemented yet
* JSON export is not implemented yet
* Graph generation is not implemented yet
* Database storage is not implemented yet

---

## Planned Features

Planned improvements:

* Export packet and session data to CSV
* Export analysis results to JSON
* Add graph generation
* Add protocol distribution statistics
* Add top IP address statistics
* Add top port statistics
* Improve error handling
* Add automated tests
* Add optional database storage
* Add progress bars for large captures
* Being more exhaustive with the packet types (detect http, https, VoiP etc...)

---

## Project Status

Implemented:

* CLI
* Input discovery
* PCAP and PCAPNG reading
* Packet decoding
* Session grouping
* Packet table display
* Session table display
* Per-file summary
* Global summary
* Rustdoc documentation

Next planned step:

```text
Export analysis results to JSON and CSV
```

````

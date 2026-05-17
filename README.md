# RustFlow

Author : ZERHOUNI Mohammed Ramzi  
Class : B3 SI RJ  

Project : RustFlow — PCAP Traffic Analyzer

---

## Project Description

RustFlow is a CLI application written in Rust that analyzes network traffic from `.pcap` files.

The goal of the project is to extract useful information from captured packets, organize and analyze this data, and display network statistics in a clear and visual way.

The project focuses on traffic observation and session analysis between clients and servers.

---

## Objectives

### Main Steps

1. Identify important information inside a packet
2. Extract these important informations
3. Bonus:
   - Store extracted data inside a database
   - Extract data from the database
   - Filter informations from the database
4. Display informations in multiple forms:
   - Tables
   - Graphs
5. Create a complete CLI interface

---

## Examples of Interesting Statistics

- Number of sessions
- Average session volume
- Average packet size per session
- Protocol distribution (TCP / UDP / ICMP)
- Top IP addresses
- Top ports
- Traffic throughput
- Packet count over time

---

## Planned Features

### PCAP Analysis
- Read `.pcap` files
- Parse Ethernet / IPv4 / TCP / UDP packets
- Extract metadata:
  - Source IP
  - Destination IP
  - Source Port
  - Destination Port
  - Protocol
  - Packet size
  - Timestamp

### Session Analysis
- Reconstruct communication sessions
- Count packets per session
- Compute transferred bytes
- Compute average packet sizes

### Data Visualization
- Terminal tables
- Graph generation
- Traffic statistics

### CLI
rustflow v 0.1.5:

```bash
rustflow --help
rustflow --files capture.pcap
rustflow --directory ./data
```
Example:

```bash
rustflow analyze capture.pcap
```

## Current capabilities

RustFlow currently supports:

- CLI input through files or directories
- `.pcap` and `.pcapng` input files
- raw packet reading
- packet count summary
- captured byte count summary

Protocol decoding and session analysis are not implemented yet.

## Current decoding support

RustFlow can currently decode basic packet metadata from Ethernet-based captures:

- Ethernet source/destination MAC addresses
- EtherType
- IPv4 source/destination addresses
- IPv6 source/destination addresses
- TCP source/destination ports and main flags
- UDP source/destination ports and payload length
- ICMPv4 / ICMPv6 identification

Session grouping, tables, CSV/JSON export, and graphs are not implemented yet.

## Current session grouping

Current session grouping supports TCP, UDP, ICMPv4, ICMPv6, and ARP.
Other protocols may be ignored during session grouping.

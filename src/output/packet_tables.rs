//! Packet table output.
//!
//! This module converts decoded packet metadata into terminal tables.
//!
//! It uses the `tabled` crate to display one row per decoded packet.
//! The table is meant for human-readable CLI output, not for data export.
//!
//! Missing metadata is displayed as `-`.
use crate::pcap::metadata::{DecodedFile, DecodedPacket, NetworkMetadata, TransportMetadata};
use std::path::PathBuf;
use tabled::{Table, Tabled};

/// Human-readable representation of one decoded packet.
///
/// This structure is used only for display. It flattens the internal
/// [`DecodedPacket`] metadata into strings that can be rendered by `tabled`.
#[derive(Tabled)]
pub struct PacketTableRow {
    /// Packet index inside the source capture file.
    #[tabled(rename = "No.")]
    pub index: usize,

    /// Packet timestamp in seconds relative to the first packet.
    #[tabled(rename = "Time")]
    pub timestamp: String,

    /// Captured packet length in bytes.
    #[tabled(rename = "Len")]
    pub captured_len: usize,

    /// Source MAC address, or `-` if unavailable.
    #[tabled(rename = "Src MAC")]
    pub src_mac: String,

    /// Destination MAC address, or `-` if unavailable.
    #[tabled(rename = "Dst MAC")]
    pub dst_mac: String,

    /// Ethernet type, formatted as hexadecimal.
    #[tabled(rename = "EtherType")]
    pub ether_type: String,

    /// Source IP address, or `-` if unavailable.
    #[tabled(rename = "Src IP")]
    pub src_ip: String,

    /// Destination IP address, or `-` if unavailable.
    #[tabled(rename = "Dst IP")]
    pub dst_ip: String,

    /// Network protocol description.
    #[tabled(rename = "Protocol")]
    pub protocol: String,

    /// Source transport port, or `-` if unavailable.
    #[tabled(rename = "Src Port")]
    pub src_port: String,

    /// Destination transport port, or `-` if unavailable.
    #[tabled(rename = "Dst Port")]
    pub dst_port: String,

    /// TCP flags or ICMP marker.
    #[tabled(rename = "Flags")]
    pub flags: String,
}

/// Converts a decoded packet into a row suitable for terminal display.
///
/// This function flattens optional Ethernet, network, and transport metadata
/// into displayable strings. Missing metadata is represented by `-`.
///
/// # Parameters
///
/// - `decoded`: decoded packet metadata.
///
/// # Returns
///
/// A [`PacketTableRow`] ready to be rendered with `tabled`.
pub fn packet_to_table_row(decoded: &DecodedPacket) -> PacketTableRow {
    let (src_mac, dst_mac, ether_type) = match &decoded.ethernet {
        Some(eth) => (
            format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                eth.src_mac.0[0],
                eth.src_mac.0[1],
                eth.src_mac.0[2],
                eth.src_mac.0[3],
                eth.src_mac.0[4],
                eth.src_mac.0[5]
            ),
            format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                eth.dst_mac.0[0],
                eth.dst_mac.0[1],
                eth.dst_mac.0[2],
                eth.dst_mac.0[3],
                eth.dst_mac.0[4],
                eth.dst_mac.0[5]
            ),
            format!("0x{:04x}", eth.ether_type),
        ),
        None => ("-".into(), "-".into(), "-".into()),
    };

    let (src_ip, dst_ip, protocol) = match &decoded.network {
        Some(NetworkMetadata::Ipv4 { src, dst, protocol }) => (
            src.to_string(),
            dst.to_string(),
            format!("IPv4({})", protocol),
        ),
        Some(NetworkMetadata::Ipv6 {
            src,
            dst,
            next_header,
        }) => (
            src.to_string(),
            dst.to_string(),
            format!("IPv6({})", next_header),
        ),
        Some(NetworkMetadata::Arp) => ("-".into(), "-".into(), "ARP".into()),
        None => ("-".into(), "-".into(), "-".into()),
    };

    let (src_port, dst_port, flags) = match &decoded.transport {
        Some(TransportMetadata::Tcp {
            src_port,
            dst_port,
            syn,
            ack,
            fin,
            rst,
        }) => (
            src_port.to_string(),
            dst_port.to_string(),
            format!(
                "{}{}{}{}",
                if *syn { "SYN " } else { "" },
                if *ack { "ACK " } else { "" },
                if *fin { "FIN " } else { "" },
                if *rst { "RST " } else { "" },
            )
            .trim()
            .to_string(),
        ),
        Some(TransportMetadata::Udp {
            src_port, dst_port, ..
        }) => (src_port.to_string(), dst_port.to_string(), "-".into()),
        Some(TransportMetadata::Icmpv4) => ("-".into(), "-".into(), "ICMPv4".into()),
        Some(TransportMetadata::Icmpv6) => ("-".into(), "-".into(), "ICMPv6".into()),
        None => ("-".into(), "-".into(), "-".into()),
    };

    PacketTableRow {
        index: decoded.index,
        timestamp: format!("{:.6}", decoded.timestamp.as_secs_f64()),
        captured_len: decoded.captured_len,
        src_mac,
        dst_mac,
        ether_type,
        src_ip,
        dst_ip,
        protocol,
        src_port,
        dst_port,
        flags,
    }
}

/// Displays all decoded packets for one source file.
///
/// The function searches the provided decoded files for the selected source
/// file, converts all packets into table rows, and prints the resulting table.
///
/// Nothing is printed if the file has no decoded packets.
pub fn display_all_for_file(decoded_files: &[DecodedFile], source_file: &PathBuf) {
    let rows: Vec<PacketTableRow> = decoded_files
        .iter()
        .find(|df| &df.source_file == source_file)
        .map(|df| df.packets.iter().map(packet_to_table_row).collect())
        .unwrap_or_default();

    if !rows.is_empty() {
        println!("{}", Table::new(rows));
    }
}

/// Displays a range of decoded packets for one source file.
///
/// The range is inclusive: both `from` and `to` are included.
///
/// If no packet index matches the range, a short message is printed instead of
/// an empty table.
///
/// # Parameters
///
/// - `decoded_files`: all decoded files.
/// - `source_file`: file for which packets should be displayed.
/// - `from`: first packet index to display.
/// - `to`: last packet index to display.
pub fn display_range_for_file(
    decoded_files: &[DecodedFile],
    source_file: &PathBuf,
    from: usize,
    to: usize,
) {
    let rows: Vec<PacketTableRow> = decoded_files
        .iter()
        .find(|df| &df.source_file == source_file)
        .map(|df| {
            df.packets
                .iter()
                .filter(|pkt| pkt.index >= from && pkt.index <= to)
                .map(packet_to_table_row)
                .collect()
        })
        .unwrap_or_default();

    if rows.is_empty() {
        println!("  No packets in range [{}, {}].", from, to);
    } else {
        println!("{}", Table::new(rows));
    }
}

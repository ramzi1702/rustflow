use crate::pcap::metadata::{DecodedFile, DecodedPacket, NetworkMetadata, TransportMetadata};
use std::path::PathBuf;
use tabled::{Table, Tabled};

#[derive(Tabled)]
pub struct PacketTableRow {
    #[tabled(rename = "No.")]
    pub index: usize,
    #[tabled(rename = "Time")]
    pub timestamp: String,
    #[tabled(rename = "Len")]
    pub captured_len: usize,
    #[tabled(rename = "Src MAC")]
    pub src_mac: String,
    #[tabled(rename = "Dst MAC")]
    pub dst_mac: String,
    #[tabled(rename = "EtherType")]
    pub ether_type: String,
    #[tabled(rename = "Src IP")]
    pub src_ip: String,
    #[tabled(rename = "Dst IP")]
    pub dst_ip: String,
    #[tabled(rename = "Protocol")]
    pub protocol: String,
    #[tabled(rename = "Src Port")]
    pub src_port: String,
    #[tabled(rename = "Dst Port")]
    pub dst_port: String,
    #[tabled(rename = "Flags")]
    pub flags: String,
}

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

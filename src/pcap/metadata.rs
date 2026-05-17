use std::{
    net::{Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    time::Duration,
};

#[derive(Debug)]
pub struct MacAddr(pub [u8; 6]);

impl std::fmt::Display for MacAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

#[allow(dead_code)]
#[derive(Debug)]
pub struct EthernetMetadata {
    pub src_mac: MacAddr,
    pub dst_mac: MacAddr,
    pub ether_type: u16,
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum NetworkMetadata {
    Ipv4 {
        src: Ipv4Addr,
        dst: Ipv4Addr,
        protocol: u8,
    },
    Ipv6 {
        src: Ipv6Addr,
        dst: Ipv6Addr,
        next_header: u8,
    },
    Arp, // no IP-level src/dst, just signal the protocol
}

#[allow(dead_code)]
#[derive(Debug)]
pub enum TransportMetadata {
    Tcp {
        src_port: u16,
        dst_port: u16,
        syn: bool,
        ack: bool,
        fin: bool,
        rst: bool,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
        payload_len: u16,
    },
    Icmpv4,
    Icmpv6,
}

#[allow(dead_code)]
#[derive(Debug)]
pub struct DecodedPacket {
    pub source_file: PathBuf,
    pub index: usize,
    pub timestamp: Duration,
    pub captured_len: usize,
    pub ethernet: Option<EthernetMetadata>,
    pub network: Option<NetworkMetadata>,
    pub transport: Option<TransportMetadata>,
}

#[derive(Debug)]
#[allow(dead_code)]
pub struct DecodedFile {
    pub source_file: PathBuf,
    pub packets: Vec<DecodedPacket>,
}

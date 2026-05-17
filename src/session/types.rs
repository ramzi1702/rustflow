// src/session/types.rs
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

/// Represents the protocol used to group packets into sessions.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SessionProtocol {
    Tcp,
    Udp,
    Icmpv4,
    Icmpv6,
    Arp,
    Other(u8),
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Layer2 {
    pub mac: [u8; 6],
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Layer3 {
    pub ip: IpAddr,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Layer4 {
    pub ip: IpAddr,
    pub port: u16,
}

/// Represents one side of a network communication.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Endpoint {
    Layer2(Layer2),
    Layer3(Layer3),
    Layer4(Layer4),
}

/// Unique identifier for one bidirectional network session.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionKey {
    pub protocol: SessionProtocol,
    pub endpoint_a: Endpoint,
    pub endpoint_b: Endpoint,
}

/// Indicates whether a packet goes from endpoint_a to endpoint_b or the opposite.
#[allow(dead_code)]
#[derive(Debug)]
pub enum PacketDirection {
    AToB,
    BToA,
}

/// Small packet reference stored inside a session.
#[allow(dead_code)]
#[derive(Debug)]
pub struct SessionPacket {
    pub source_file: PathBuf,
    pub packet_index: usize,
    pub timestamp: Duration,
    pub captured_len: usize,
    pub direction: PacketDirection,
}

/// Represents one grouped network session.
#[allow(dead_code)]
#[derive(Debug)]
pub struct NetworkSession {
    pub key: SessionKey,
    pub source_file: PathBuf, // ← file where the session was first seen
    pub packets: Vec<SessionPacket>,
}

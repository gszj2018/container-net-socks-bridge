//! Bounded control packets. Descriptor handling belongs to the Unix transport.

use std::io::{self, Write};

use serde::Serialize;
use thiserror::Error;

use super::message::{AttachTun, ErrorMessage, Hello, Message, Offer, SessionMessage, Status};

pub const MAX_PACKET_SIZE: usize = 16 * 1024;
const HEADER_SIZE: usize = 12;
const MAGIC: [u8; 4] = *b"CSBR";
const VERSION: u16 = 1;

#[derive(Debug, Error)]
pub enum CodecError {
    #[error("packet is too short or exceeds the size limit")]
    InvalidSize,
    #[error("invalid protocol magic")]
    InvalidMagic,
    #[error("unsupported protocol version {0}")]
    InvalidVersion(u16),
    #[error("unknown message type {0}")]
    InvalidType(u16),
    #[error("packet body length does not match header")]
    InvalidLength,
    #[error("invalid JSON body: {0}")]
    Json(#[from] serde_json::Error),
}

struct LimitedBody {
    bytes: Vec<u8>,
    exceeded: bool,
}

impl Write for LimitedBody {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.len() > MAX_PACKET_SIZE - HEADER_SIZE - self.bytes.len() {
            self.exceeded = true;
            return Err(io::Error::new(io::ErrorKind::InvalidData, "body exceeds packet limit"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn serialize<T: Serialize>(value: &T) -> Result<Vec<u8>, CodecError> {
    let mut writer = LimitedBody {
        bytes: Vec::new(),
        exceeded: false,
    };
    let result = serde_json::to_writer(&mut writer, value);
    if writer.exceeded {
        return Err(CodecError::InvalidSize);
    }
    result?;
    Ok(writer.bytes)
}

pub fn encode(message: &Message) -> Result<Vec<u8>, CodecError> {
    let (kind, body) = match message {
        Message::Hello(value) => (1_u16, serialize(value)?),
        Message::Offer(value) => (2, serialize(value)?),
        Message::AttachTun(value) => (3, serialize(value)?),
        Message::Attached(value) => (4, serialize(value)?),
        Message::Ping(value) => (5, serialize(value)?),
        Message::Pong(value) => (6, serialize(value)?),
        Message::Status(value) => (7, serialize(value)?),
        Message::Stop(value) => (8, serialize(value)?),
        Message::Stopped(value) => (9, serialize(value)?),
        Message::Error(value) => (10, serialize(value)?),
    };
    if body.len() > MAX_PACKET_SIZE - HEADER_SIZE {
        return Err(CodecError::InvalidSize);
    }
    let mut packet = Vec::with_capacity(HEADER_SIZE + body.len());
    packet.extend_from_slice(&MAGIC);
    packet.extend_from_slice(&VERSION.to_be_bytes());
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&(body.len() as u32).to_be_bytes());
    packet.extend_from_slice(&body);
    Ok(packet)
}

pub fn decode(packet: &[u8]) -> Result<Message, CodecError> {
    if !(HEADER_SIZE..=MAX_PACKET_SIZE).contains(&packet.len()) {
        return Err(CodecError::InvalidSize);
    }
    if packet[..4] != MAGIC {
        return Err(CodecError::InvalidMagic);
    }
    let version = u16::from_be_bytes([packet[4], packet[5]]);
    if version != VERSION {
        return Err(CodecError::InvalidVersion(version));
    }
    let kind = u16::from_be_bytes([packet[6], packet[7]]);
    let body_len = u32::from_be_bytes([packet[8], packet[9], packet[10], packet[11]]) as usize;
    if body_len != packet.len() - HEADER_SIZE {
        return Err(CodecError::InvalidLength);
    }
    let body = &packet[HEADER_SIZE..];
    Ok(match kind {
        1 => Message::Hello(serde_json::from_slice::<Hello>(body)?),
        2 => Message::Offer(serde_json::from_slice::<Offer>(body)?),
        3 => Message::AttachTun(serde_json::from_slice::<AttachTun>(body)?),
        4 => Message::Attached(serde_json::from_slice::<SessionMessage>(body)?),
        5 => Message::Ping(serde_json::from_slice::<SessionMessage>(body)?),
        6 => Message::Pong(serde_json::from_slice::<SessionMessage>(body)?),
        7 => Message::Status(serde_json::from_slice::<Status>(body)?),
        8 => Message::Stop(serde_json::from_slice::<SessionMessage>(body)?),
        9 => Message::Stopped(serde_json::from_slice::<SessionMessage>(body)?),
        10 => Message::Error(serde_json::from_slice::<ErrorMessage>(body)?),
        _ => return Err(CodecError::InvalidType(kind)),
    })
}

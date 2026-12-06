//! Length-prefixed frames on `spawner.sock` (T06 §4.3.1).
//!
//! A frame is a big-endian `u32` length `L`, a one-byte type and `L - 1`
//! payload bytes. `L` counts the type byte, so the smallest frame is
//! `L = 1` (an empty payload) and the largest is [`MAX_FRAME_LEN`].
//!
//! Which data frames a connection carries depends on its [`StreamMode`]:
//! the decoder checks a frame's direction and mode from its header, before
//! the payload is buffered.

use std::io::{self, Read, Write};

use thiserror::Error;

/// Largest permitted value of the length prefix (type byte plus 1 MiB payload).
pub const MAX_FRAME_LEN: u32 = 1_048_577;
/// Largest control payload: one UTF-8 JSON object.
pub const MAX_CONTROL_PAYLOAD: usize = 1_048_576;
/// Largest stdout, stderr, stdin or pty payload.
pub const MAX_DATA_PAYLOAD: usize = 65_536;

/// Which end of the connection wrote the frame being decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// `andromedad` → helper.
    ToHelper,
    /// helper → `andromedad`.
    ToClient,
}

/// Which data frames a connection carries (T06 §4.3.1). A process
/// connection whose `spawn` asked for a terminal (`stdio` = `pty`) carries
/// [`FrameType::Pty`] in both directions and none of the four pipe frames;
/// every other connection carries the pipe frames and no `Pty` frame.
/// Control frames travel in both modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StreamMode {
    #[default]
    Pipe,
    Pty,
}

/// The type byte of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Control = 0x01,
    Stdout = 0x02,
    Stderr = 0x03,
    Stdin = 0x04,
    StdinClose = 0x05,
    /// Terminal bytes: what the target's terminal shows, towards the
    /// client; keyboard input, towards the helper (T06-18).
    Pty = 0x06,
}

impl FrameType {
    /// Map a type byte to a frame type.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x01 => Some(Self::Control),
            0x02 => Some(Self::Stdout),
            0x03 => Some(Self::Stderr),
            0x04 => Some(Self::Stdin),
            0x05 => Some(Self::StdinClose),
            0x06 => Some(Self::Pty),
            _ => None,
        }
    }

    /// Whether this frame type may travel in `direction`.
    #[must_use]
    pub const fn allowed(self, direction: Direction) -> bool {
        match self {
            Self::Control | Self::Pty => true,
            Self::Stdout | Self::Stderr => matches!(direction, Direction::ToClient),
            Self::Stdin | Self::StdinClose => matches!(direction, Direction::ToHelper),
        }
    }

    /// Whether this frame type may travel on a connection in `mode`.
    #[must_use]
    pub const fn allowed_in(self, mode: StreamMode) -> bool {
        match self {
            Self::Control => true,
            Self::Pty => matches!(mode, StreamMode::Pty),
            Self::Stdout | Self::Stderr | Self::Stdin | Self::StdinClose => {
                matches!(mode, StreamMode::Pipe)
            }
        }
    }

    const fn max_payload(self) -> usize {
        match self {
            Self::Control => MAX_CONTROL_PAYLOAD,
            Self::Stdout | Self::Stderr | Self::Stdin | Self::Pty => MAX_DATA_PAYLOAD,
            Self::StdinClose => 0,
        }
    }
}

/// One decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// A JSON control message. The text is valid UTF-8 but not yet parsed.
    Control(String),
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Stdin(Vec<u8>),
    StdinClose,
    Pty(Vec<u8>),
}

impl Frame {
    #[must_use]
    pub const fn frame_type(&self) -> FrameType {
        match self {
            Self::Control(_) => FrameType::Control,
            Self::Stdout(_) => FrameType::Stdout,
            Self::Stderr(_) => FrameType::Stderr,
            Self::Stdin(_) => FrameType::Stdin,
            Self::StdinClose => FrameType::StdinClose,
            Self::Pty(_) => FrameType::Pty,
        }
    }

    fn payload(&self) -> &[u8] {
        match self {
            Self::Control(text) => text.as_bytes(),
            Self::Stdout(bytes) | Self::Stderr(bytes) | Self::Stdin(bytes) | Self::Pty(bytes) => {
                bytes
            }
            Self::StdinClose => &[],
        }
    }

    /// Serialize the frame for `direction`. The connection's mode is not
    /// checked here: the writer knows it ([`Frame::encode_in`] checks both).
    ///
    /// # Errors
    /// Returns [`FrameError::WrongDirection`] when the type may not travel in
    /// `direction`, and [`FrameError::PayloadTooLarge`] when the payload
    /// exceeds the limit of its type.
    pub fn encode(&self, direction: Direction) -> Result<Vec<u8>, FrameError> {
        let kind = self.frame_type();
        if !kind.allowed(direction) {
            return Err(FrameError::WrongDirection(kind));
        }
        let payload = self.payload();
        if payload.len() > kind.max_payload() {
            return Err(FrameError::PayloadTooLarge {
                kind,
                len: payload.len(),
            });
        }
        // The payload limit keeps the length far below u32::MAX.
        let len = u32::try_from(payload.len() + 1).map_err(|_| FrameError::PayloadTooLarge {
            kind,
            len: payload.len(),
        })?;
        let mut out = Vec::with_capacity(payload.len() + 5);
        out.extend_from_slice(&len.to_be_bytes());
        out.push(kind as u8);
        out.extend_from_slice(payload);
        Ok(out)
    }

    /// [`Frame::encode`] for a connection in `mode`.
    ///
    /// # Errors
    /// As for [`Frame::encode`], and [`FrameError::WrongMode`] when the type
    /// may not travel on a connection in `mode`.
    pub fn encode_in(&self, direction: Direction, mode: StreamMode) -> Result<Vec<u8>, FrameError> {
        let kind = self.frame_type();
        if kind.allowed(direction) && !kind.allowed_in(mode) {
            return Err(FrameError::WrongMode(kind, mode));
        }
        self.encode(direction)
    }
}

/// A framing violation. Every variant maps to the wire error `bad_frame`
/// and closes the connection (T06 §4.3.1).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FrameError {
    #[error("frame length {0} is outside 1..={MAX_FRAME_LEN}")]
    BadLength(u32),
    #[error("unknown frame type {0:#04x}")]
    UnknownType(u8),
    #[error("{0:?} frames may not travel in this direction")]
    WrongDirection(FrameType),
    #[error("{0:?} frames may not travel on a {1:?} connection")]
    WrongMode(FrameType, StreamMode),
    #[error("{kind:?} payload of {len} bytes exceeds its limit")]
    PayloadTooLarge { kind: FrameType, len: usize },
    #[error("control payload is not valid UTF-8")]
    NotUtf8,
    #[error("connection closed inside a frame")]
    Truncated,
}

/// Incremental decoder for frames arriving in `direction`.
///
/// Push whatever bytes the socket returned, then drain complete frames. The
/// length prefix, the direction and the mode are checked as soon as the
/// header arrives, so an oversized or misplaced frame is rejected before
/// its payload is buffered.
#[derive(Debug)]
pub struct FrameDecoder {
    direction: Direction,
    mode: StreamMode,
    buf: Vec<u8>,
    failed: Option<FrameError>,
}

impl FrameDecoder {
    /// A decoder for a connection in [`StreamMode::Pipe`]: control
    /// connections, and process connections without a terminal.
    #[must_use]
    pub const fn new(direction: Direction) -> Self {
        Self::new_in(direction, StreamMode::Pipe)
    }

    /// A decoder for a connection in `mode`.
    #[must_use]
    pub const fn new_in(direction: Direction, mode: StreamMode) -> Self {
        Self {
            direction,
            mode,
            buf: Vec::new(),
            failed: None,
        }
    }

    /// Append bytes read from the connection.
    pub fn push(&mut self, bytes: &[u8]) {
        if self.failed.is_none() {
            self.buf.extend_from_slice(bytes);
        }
    }

    /// Number of buffered bytes that do not yet form a frame.
    #[must_use]
    pub fn pending(&self) -> usize {
        self.buf.len()
    }

    /// Decode the next complete frame, if one is buffered.
    ///
    /// # Errors
    /// Returns the first framing violation. The decoder is then poisoned and
    /// returns the same error on every later call, because the stream can no
    /// longer be resynchronized.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, FrameError> {
        if let Some(err) = &self.failed {
            return Err(err.clone());
        }
        match self.decode() {
            Ok(frame) => Ok(frame),
            Err(err) => {
                self.buf.clear();
                self.failed = Some(err.clone());
                Err(err)
            }
        }
    }

    /// Report a clean end of stream.
    ///
    /// # Errors
    /// Returns [`FrameError::Truncated`] when the stream ended inside a frame.
    pub fn finish(&self) -> Result<(), FrameError> {
        if let Some(err) = &self.failed {
            return Err(err.clone());
        }
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(FrameError::Truncated)
        }
    }

    fn decode(&mut self) -> Result<Option<Frame>, FrameError> {
        let Some(header) = self.buf.get(..4) else {
            return Ok(None);
        };
        let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        if len == 0 || len > MAX_FRAME_LEN {
            return Err(FrameError::BadLength(len));
        }
        let Some(&type_byte) = self.buf.get(4) else {
            return Ok(None);
        };
        let kind = FrameType::from_byte(type_byte).ok_or(FrameError::UnknownType(type_byte))?;
        if !kind.allowed(self.direction) {
            return Err(FrameError::WrongDirection(kind));
        }
        if !kind.allowed_in(self.mode) {
            return Err(FrameError::WrongMode(kind, self.mode));
        }
        let payload_len = (len - 1) as usize;
        if payload_len > kind.max_payload() {
            return Err(FrameError::PayloadTooLarge {
                kind,
                len: payload_len,
            });
        }
        let total = 5 + payload_len;
        if self.buf.len() < total {
            return Ok(None);
        }
        let payload: Vec<u8> = self.buf[5..total].to_vec();
        self.buf.drain(..total);
        Ok(Some(match kind {
            FrameType::Control => {
                Frame::Control(String::from_utf8(payload).map_err(|_| FrameError::NotUtf8)?)
            }
            FrameType::Stdout => Frame::Stdout(payload),
            FrameType::Stderr => Frame::Stderr(payload),
            FrameType::Stdin => Frame::Stdin(payload),
            FrameType::StdinClose => Frame::StdinClose,
            FrameType::Pty => Frame::Pty(payload),
        }))
    }
}

/// Errors from the blocking frame helpers.
#[derive(Debug, Error)]
pub enum ReadFrameError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Read one frame from a blocking reader on a connection in
/// [`StreamMode::Pipe`]. Returns `Ok(None)` on a clean end of stream
/// between frames.
///
/// # Errors
/// Returns a framing violation, [`FrameError::Truncated`] when the stream
/// ends inside a frame, or the reader's I/O error.
pub fn read_frame<R: Read>(
    reader: &mut R,
    direction: Direction,
) -> Result<Option<Frame>, ReadFrameError> {
    read_frame_in(reader, direction, StreamMode::Pipe)
}

/// [`read_frame`] on a connection in `mode`.
///
/// # Errors
/// As for [`read_frame`].
pub fn read_frame_in<R: Read>(
    reader: &mut R,
    direction: Direction,
    mode: StreamMode,
) -> Result<Option<Frame>, ReadFrameError> {
    let mut decoder = FrameDecoder::new_in(direction, mode);
    let mut header = [0_u8; 5];
    let mut filled = 0;
    while filled < header.len() {
        let n = match reader.read(&mut header[filled..]) {
            Ok(n) => n,
            // A signal interrupted the read before any byte arrived; retry
            // like `read_exact` does for the payload.
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err.into()),
        };
        if n == 0 {
            return if filled == 0 {
                Ok(None)
            } else {
                Err(FrameError::Truncated.into())
            };
        }
        filled += n;
        // Check the length and type as early as possible.
        decoder.push(&header[filled - n..filled]);
        if let Some(frame) = decoder.next_frame()? {
            return Ok(Some(frame));
        }
    }
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let mut payload = vec![0_u8; len - 1];
    reader.read_exact(&mut payload).map_err(|err| {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            ReadFrameError::Frame(FrameError::Truncated)
        } else {
            ReadFrameError::Io(err)
        }
    })?;
    decoder.push(&payload);
    Ok(Some(decoder.next_frame()?.ok_or(FrameError::Truncated)?))
}

/// Write one frame to a blocking writer.
///
/// # Errors
/// Returns the encoding error or the writer's I/O error.
pub fn write_frame<W: Write>(
    writer: &mut W,
    frame: &Frame,
    direction: Direction,
) -> Result<(), ReadFrameError> {
    writer.write_all(&frame.encode(direction)?)?;
    Ok(())
}

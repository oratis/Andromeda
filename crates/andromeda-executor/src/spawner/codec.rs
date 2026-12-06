//! Frame I/O over tokio streams, shared by the helper and its client.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::proto::{Direction, Frame, FrameDecoder, FrameError, ReadFrameError, StreamMode};

/// Read one frame on a connection in [`StreamMode::Pipe`]. Returns
/// `Ok(None)` on a clean end of stream between frames.
///
/// # Errors
/// A framing violation (checked on the header before the payload is read),
/// a truncated frame, or the stream's I/O error.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    direction: Direction,
) -> Result<Option<Frame>, ReadFrameError> {
    read_frame_in(reader, direction, StreamMode::Pipe).await
}

/// [`read_frame`] on a connection in `mode`: a process connection with a
/// terminal carries `pty` frames instead of the pipe frames (T06 §4.3.1).
///
/// # Errors
/// As for [`read_frame`]; a frame of the other mode is
/// [`FrameError::WrongMode`].
pub async fn read_frame_in<R: AsyncRead + Unpin>(
    reader: &mut R,
    direction: Direction,
    mode: StreamMode,
) -> Result<Option<Frame>, ReadFrameError> {
    let mut header = [0_u8; 5];
    let mut filled = 0;
    while filled < header.len() {
        let n = reader.read(&mut header[filled..]).await?;
        if n == 0 {
            return if filled == 0 {
                Ok(None)
            } else {
                Err(FrameError::Truncated.into())
            };
        }
        filled += n;
    }
    let mut decoder = FrameDecoder::new_in(direction, mode);
    decoder.push(&header);
    if let Some(frame) = decoder.next_frame()? {
        return Ok(Some(frame));
    }
    let len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let mut payload = vec![0_u8; len - 1];
    reader.read_exact(&mut payload).await.map_err(|err| {
        if err.kind() == std::io::ErrorKind::UnexpectedEof {
            ReadFrameError::Frame(FrameError::Truncated)
        } else {
            ReadFrameError::Io(err)
        }
    })?;
    decoder.push(&payload);
    Ok(Some(decoder.next_frame()?.ok_or(FrameError::Truncated)?))
}

/// Write one frame and flush it.
///
/// # Errors
/// The encoding error or the stream's I/O error.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
    direction: Direction,
) -> Result<(), ReadFrameError> {
    writer.write_all(&frame.encode(direction)?).await?;
    writer.flush().await?;
    Ok(())
}

/// [`write_frame`] on a connection in `mode`: a frame of the other mode is
/// refused before a byte is written.
///
/// # Errors
/// As for [`write_frame`], and [`FrameError::WrongMode`].
pub async fn write_frame_in<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &Frame,
    direction: Direction,
    mode: StreamMode,
) -> Result<(), ReadFrameError> {
    writer.write_all(&frame.encode_in(direction, mode)?).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::FrameType;

    /// T06-18: on a terminal connection `pty` frames cross in both
    /// directions and the pipe frames are `bad_frame`; on any other
    /// connection it is the other way round, decided from the header.
    #[tokio::test]
    async fn the_connection_mode_decides_the_data_frames() {
        for direction in [Direction::ToHelper, Direction::ToClient] {
            let (mut a, mut b) = tokio::io::duplex(64);
            let frame = Frame::Pty(b"\x1b[A".to_vec());
            write_frame_in(&mut a, &frame, direction, StreamMode::Pty)
                .await
                .unwrap();
            assert_eq!(
                read_frame_in(&mut b, direction, StreamMode::Pty)
                    .await
                    .unwrap(),
                Some(frame.clone())
            );
            // A pipe connection refuses it from the header alone.
            a.write_all(&[0, 0, 0, 4, 0x06]).await.unwrap();
            assert!(matches!(
                read_frame(&mut b, direction).await.unwrap_err(),
                ReadFrameError::Frame(FrameError::WrongMode(FrameType::Pty, StreamMode::Pipe))
            ));
            let err = write_frame_in(&mut a, &frame, direction, StreamMode::Pipe)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                ReadFrameError::Frame(FrameError::WrongMode(..))
            ));
        }
        let pipe_frames = [
            (Direction::ToHelper, 0x04),
            (Direction::ToHelper, 0x05),
            (Direction::ToClient, 0x02),
            (Direction::ToClient, 0x03),
        ];
        for (direction, kind) in pipe_frames {
            let (mut a, mut b) = tokio::io::duplex(64);
            a.write_all(&[0, 0, 0, 1, kind]).await.unwrap();
            assert!(matches!(
                read_frame_in(&mut b, direction, StreamMode::Pty)
                    .await
                    .unwrap_err(),
                ReadFrameError::Frame(FrameError::WrongMode(_, StreamMode::Pty))
            ));
        }
        let (mut a, mut b) = tokio::io::duplex(64);
        let control = Frame::Control("{\"type\":\"ping\"}".into());
        write_frame_in(&mut a, &control, Direction::ToHelper, StreamMode::Pty)
            .await
            .unwrap();
        assert_eq!(
            read_frame_in(&mut b, Direction::ToHelper, StreamMode::Pty)
                .await
                .unwrap(),
            Some(control)
        );
    }

    #[tokio::test]
    async fn frames_cross_a_stream() {
        let (mut a, mut b) = tokio::io::duplex(64);
        let frames = vec![
            Frame::Control("{\"type\":\"ping\"}".into()),
            Frame::Stdin(vec![7; 100]),
            Frame::StdinClose,
        ];
        let sent = frames.clone();
        let writer = tokio::spawn(async move {
            for frame in &sent {
                write_frame(&mut a, frame, Direction::ToHelper)
                    .await
                    .unwrap();
            }
        });
        for frame in frames {
            assert_eq!(
                read_frame(&mut b, Direction::ToHelper).await.unwrap(),
                Some(frame)
            );
        }
        writer.await.unwrap();
        assert_eq!(read_frame(&mut b, Direction::ToHelper).await.unwrap(), None);
    }

    #[tokio::test]
    async fn oversized_headers_fail_before_the_payload() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0xff, 0xff, 0xff, 0xff, 0x01]).await.unwrap();
        let err = read_frame(&mut b, Direction::ToHelper).await.unwrap_err();
        assert!(matches!(
            err,
            ReadFrameError::Frame(FrameError::BadLength(_))
        ));
        a.write_all(&[0, 0, 0, 2, 0x02, 0]).await.unwrap();
        let err = read_frame(&mut b, Direction::ToHelper).await.unwrap_err();
        assert!(matches!(
            err,
            ReadFrameError::Frame(FrameError::WrongDirection(_))
        ));
        drop(a);
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&[0, 0, 0, 9, 0x01, b'{']).await.unwrap();
        drop(a);
        let err = read_frame(&mut b, Direction::ToHelper).await.unwrap_err();
        assert!(matches!(err, ReadFrameError::Frame(FrameError::Truncated)));
    }
}

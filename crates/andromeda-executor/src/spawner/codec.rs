//! Frame I/O over tokio streams, shared by the helper and its client.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::proto::{Direction, Frame, FrameDecoder, FrameError, ReadFrameError};

/// Read one frame. Returns `Ok(None)` on a clean end of stream between frames.
///
/// # Errors
/// A framing violation (checked on the header before the payload is read),
/// a truncated frame, or the stream's I/O error.
pub async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    direction: Direction,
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
    let mut decoder = FrameDecoder::new(direction);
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

#[cfg(test)]
mod tests {
    use super::*;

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

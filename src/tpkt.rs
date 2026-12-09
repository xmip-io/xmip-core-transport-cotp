//! TPKT, RFC 1006 section 6: the four-byte frame that carries one TPDU over
//! TCP, because TCP is a byte stream and ISO transport needs packets.
//!
//! `03 00 LL LL` — version 3, a reserved zero, and the length of the whole
//! frame, header included, big-endian. Nothing else; the TPDU follows.

use std::io::{Read, Write};

use transport::error::{Result, classify, protocol_error};

/// The only TPKT version there is.
pub const VERSION: u8 = 3;
/// The frame header: version, reserved, two length bytes.
pub const HEADER_LEN: usize = 4;
/// The most a frame's length field can say.
pub const MAX_FRAME: usize = 65_535;

/// Start a frame in `frame`, emptied: its header, with the length left for
/// [`send`] to fill in. The TPDU is written after it.
pub fn begin(frame: &mut Vec<u8>) {
    frame.clear();
    frame.extend_from_slice(&[VERSION, 0, 0, 0]);
}

/// Fill in the length of the frame [`begin`] started in `frame`, and write
/// it in one call, so header and TPDU leave together.
///
/// # Errors
/// A TPDU that does not fit a sixteen-bit length, a frame without its
/// header, or a peer that went away.
pub fn send(writer: &mut impl Write, frame: &mut [u8]) -> Result<()> {
    #[expect(
        clippy::map_err_ignore,
        reason = "a TryFromIntError says only that the length did not fit, which the message says"
    )]
    let length = u16::try_from(frame.len())
        .map_err(|_| protocol_error("a TPDU over what a TPKT frame carries"))?;
    let Some([.., high, low]) = frame.first_chunk_mut::<HEADER_LEN>() else {
        return Err(protocol_error("a TPKT frame without its header"));
    };
    [*high, *low] = length.to_be_bytes();
    writer
        .write_all(frame)
        .map_err(|e| classify("writing a TPKT frame", &e))?;
    writer
        .flush()
        .map_err(|e| classify("flushing a TPKT frame", &e))
}

/// Read one frame's TPDU into `tpdu`, emptied first: `false` when the peer
/// closed between frames.
///
/// # Errors
/// A version that is not 3, a length shorter than the header itself, or a
/// connection that closes mid-frame.
pub fn read_frame(reader: &mut impl Read, tpdu: &mut Vec<u8>) -> Result<bool> {
    let mut version = [0u8; 1];
    let first = reader
        .read(&mut version)
        .map_err(|e| classify("reading a TPKT header", &e))?;
    if first == 0 {
        return Ok(false);
    }
    let mut rest = [0u8; HEADER_LEN - 1];
    reader
        .read_exact(&mut rest)
        .map_err(|e| classify("reading a TPKT header", &e))?;
    let ([version], [_, high, low]) = (version, rest);
    if version != VERSION {
        return Err(protocol_error(format!(
            "a TPKT version {version} where only 3 exists"
        )));
    }
    let body = usize::from(u16::from_be_bytes([high, low]))
        .checked_sub(HEADER_LEN)
        .filter(|&body| body > 0)
        .ok_or_else(|| protocol_error("a TPKT frame shorter than its own header"))?;
    tpdu.clear();
    tpdu.resize(body, 0);
    reader
        .read_exact(tpdu)
        .map_err(|e| classify("reading a TPDU", &e))?;
    Ok(true)
}

/// Write `tpdu` as one frame from a buffer of its own, as a test's far end
/// does.
#[cfg(test)]
pub(crate) fn write_frame(writer: &mut impl Write, tpdu: &[u8]) -> Result<()> {
    let mut frame = Vec::new();
    begin(&mut frame);
    frame.extend_from_slice(tpdu);
    send(writer, &mut frame)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn a_frame_round_trips_with_its_length_in_the_header() {
        let mut wire = Vec::new();
        write_frame(&mut wire, &[0xF0, 0x80, b'h', b'i']).expect("write");
        assert_eq!(wire, [3, 0, 0, 8, 0xF0, 0x80, b'h', b'i']);
        let mut back = vec![9; 99];
        assert!(read_frame(&mut wire.as_slice(), &mut back).expect("read"));
        assert_eq!(back, [0xF0, 0x80, b'h', b'i'], "emptied first");
        assert!(!read_frame(&mut &b""[..], &mut back).expect("closed"));
    }

    #[test]
    fn what_is_not_tpkt_is_refused() {
        let mut tpdu = Vec::new();
        assert!(
            !read_frame(&mut &[2u8, 0, 0, 5, 0][..], &mut tpdu)
                .expect_err("v2")
                .retryable
        );
        assert_matches!(
            read_frame(&mut &[3u8, 0, 0, 4][..], &mut tpdu),
            Err(_),
            "no TPDU"
        );
        assert_matches!(
            read_frame(&mut &[3u8, 0, 0, 9, 1][..], &mut tpdu),
            Err(_),
            "short"
        );
        let mut sink = Vec::new();
        assert_matches!(write_frame(&mut sink, &vec![0u8; MAX_FRAME]), Err(_));
        assert_matches!(send(&mut sink, &mut [3, 0]), Err(_), "no header");
    }
}

//! COTP class 0 TPDUs, ISO 8073 as RFC 1006 profiles it: the four that a
//! connection needs and nothing the class does not use.
//!
//! Every TPDU opens with a length indicator — the header's length, itself
//! excluded — and a code byte. Connect request and confirm carry a variable
//! part of `code length value` parameters, of which three matter here: the
//! TPDU size (0xC0), the calling TSAP (0xC1) and the called TSAP (0xC2). Data
//! carries one byte whose top bit says whether the segment ends the message.

use transport::error::{Result, protocol_error};

// The size code proposed by default is the declaration's, which a
// Location's `tpdu_size_code` defaults to.
use crate::declaration::DEFAULT_SIZE_CODE;

/// The largest size code class 0 negotiates: 2^13, 8192 bytes.
const MAX_SIZE_CODE: u8 = 13;
/// The smallest: 2^7, 128 bytes.
const MIN_SIZE_CODE: u8 = 7;

const CR: u8 = 0xE0;
const CC: u8 = 0xD0;
const DT: u8 = 0xF0;
const DR: u8 = 0x80;
const PARAM_SIZE: u8 = 0xC0;
const PARAM_SRC_TSAP: u8 = 0xC1;
const PARAM_DST_TSAP: u8 = 0xC2;

/// What a DT TPDU holds before its data: the length indicator, the code,
/// and the byte with the EOT bit.
pub const DT_HEADER: usize = 3;

/// One transport protocol data unit, borrowing the bytes it was read from
/// or is written from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tpdu<'a> {
    /// CR: the caller names both TSAPs and proposes a size.
    ConnectRequest(Connect<'a>),
    /// CC: the called side echoes the TSAPs and settles the size.
    ConnectConfirm(Connect<'a>),
    /// DT: one segment of a message; `last` is the EOT bit.
    Data { last: bool, payload: &'a [u8] },
    /// DR: either side ends the connection.
    Disconnect { reason: u8 },
}

/// What CR and CC carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Connect<'a> {
    pub src_ref: u16,
    pub dst_ref: u16,
    /// The size code: the TPDU may be 2^code bytes.
    pub size_code: u8,
    pub src_tsap: &'a [u8],
    pub dst_tsap: &'a [u8],
}

/// The largest TPDU a size code allows.
#[must_use]
pub fn size_of(code: u8) -> usize {
    1usize << code.clamp(MIN_SIZE_CODE, MAX_SIZE_CODE)
}

/// Append `tpdu` to `out` as bytes on the wire.
///
/// # Errors
/// A connect TPDU whose TSAP is over what its parameter's length byte
/// counts, or whose header is over what its length indicator counts.
pub fn encode(tpdu: &Tpdu<'_>, out: &mut Vec<u8>) -> Result<()> {
    match *tpdu {
        Tpdu::ConnectRequest(connect) => encode_connect(CR, &connect, out)?,
        Tpdu::ConnectConfirm(connect) => encode_connect(CC, &connect, out)?,
        Tpdu::Data { last, payload } => {
            out.extend_from_slice(&[2, DT, if last { 0x80 } else { 0x00 }]);
            out.extend_from_slice(payload);
        }
        Tpdu::Disconnect { reason } => out.extend_from_slice(&[6, DR, 0, 0, 0, 0, reason]),
    }
    Ok(())
}

/// A CR or CC: its length indicator, then the header it counts, which is
/// built first. Once a connection, so its own buffer.
#[expect(
    clippy::map_err_ignore,
    reason = "a TryFromIntError says only that the length did not fit, which the message says"
)]
fn encode_connect(code: u8, connect: &Connect<'_>, out: &mut Vec<u8>) -> Result<()> {
    let mut header = vec![code];
    header.extend_from_slice(&connect.dst_ref.to_be_bytes());
    header.extend_from_slice(&connect.src_ref.to_be_bytes());
    header.extend_from_slice(&[0, PARAM_SIZE, 1, connect.size_code]);
    for (param, tsap) in [
        (PARAM_SRC_TSAP, connect.src_tsap),
        (PARAM_DST_TSAP, connect.dst_tsap),
    ] {
        let length = u8::try_from(tsap.len())
            .map_err(|_| protocol_error("a TSAP over the 255 bytes its parameter counts"))?;
        header.extend_from_slice(&[param, length]);
        header.extend_from_slice(tsap);
    }
    let li = u8::try_from(header.len()).map_err(|_| {
        protocol_error("a connect TPDU over the 255 bytes its length indicator counts")
    })?;
    out.push(li);
    out.extend_from_slice(&header);
    Ok(())
}

/// Read one TPDU, borrowing its payload and TSAPs from `bytes`.
///
/// # Errors
/// A length indicator past the end, a code class 0 does not use, or a
/// parameter that runs off the header.
pub fn decode(bytes: &[u8]) -> Result<Tpdu<'_>> {
    let (&li, rest) = bytes
        .split_first()
        .ok_or_else(|| protocol_error("an empty TPDU"))?;
    let (header, payload) = rest
        .split_at_checked(usize::from(li))
        .ok_or_else(|| protocol_error("a TPDU length indicator past the end"))?;
    let (&code, fields) = header
        .split_first()
        .ok_or_else(|| protocol_error("a TPDU length indicator past the end"))?;
    match code & 0xF0 {
        CR => decode_connect(fields).map(Tpdu::ConnectRequest),
        CC => decode_connect(fields).map(Tpdu::ConnectConfirm),
        DT => match *fields {
            [eot] => Ok(Tpdu::Data {
                last: eot & 0x80 != 0,
                payload,
            }),
            _ => Err(protocol_error("a class 0 DT whose header is not two bytes")),
        },
        DR => Ok(Tpdu::Disconnect {
            reason: fields.get(4).copied().unwrap_or(0),
        }),
        other => Err(protocol_error(format!(
            "TPDU code {other:#04x} is not one class 0 uses"
        ))),
    }
}

/// A CR's or CC's header after its code: the references, the class, then
/// `code length value` parameters to its end.
fn decode_connect(fields: &[u8]) -> Result<Connect<'_>> {
    let (&[dst_high, dst_low, src_high, src_low, class], mut parameters) = fields
        .split_first_chunk::<5>()
        .ok_or_else(|| protocol_error("a connect TPDU shorter than its fixed part"))?;
    if class & 0xF0 != 0 {
        return Err(protocol_error("a connect for a class other than 0"));
    }
    let mut connect = Connect {
        dst_ref: u16::from_be_bytes([dst_high, dst_low]),
        src_ref: u16::from_be_bytes([src_high, src_low]),
        size_code: DEFAULT_SIZE_CODE,
        src_tsap: &[],
        dst_tsap: &[],
    };
    while !parameters.is_empty() {
        let (&[code, length], rest) = parameters
            .split_first_chunk::<2>()
            .ok_or_else(|| protocol_error("a parameter without its length"))?;
        let (value, after) = rest
            .split_at_checked(usize::from(length))
            .ok_or_else(|| protocol_error("a parameter that runs off the header"))?;
        match code {
            PARAM_SIZE => {
                connect.size_code = value.first().copied().unwrap_or(DEFAULT_SIZE_CODE);
            }
            PARAM_SRC_TSAP => connect.src_tsap = value,
            PARAM_DST_TSAP => connect.dst_tsap = value,
            _ => {}
        }
        parameters = after;
    }
    Ok(connect)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    fn connect() -> Connect<'static> {
        Connect {
            src_ref: 1,
            dst_ref: 0,
            size_code: 10,
            src_tsap: &[0x01, 0x00],
            dst_tsap: &[0x01, 0x02],
        }
    }

    /// `tpdu` on the wire, in a buffer of its own.
    fn encoded(tpdu: &Tpdu<'_>) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        encode(tpdu, &mut out).map(|()| out)
    }

    #[test]
    fn every_tpdu_round_trips() {
        for tpdu in [
            Tpdu::ConnectRequest(connect()),
            Tpdu::ConnectConfirm(connect()),
            Tpdu::Data {
                last: true,
                payload: b"hello",
            },
            Tpdu::Data {
                last: false,
                payload: &[],
            },
            Tpdu::Disconnect { reason: 0x80 },
        ] {
            let bytes = encoded(&tpdu).expect("encode");
            assert_eq!(decode(&bytes).expect("decode"), tpdu);
        }
        let cr = encoded(&Tpdu::ConnectRequest(connect())).expect("encode");
        assert_eq!(&cr[..7], &[17, 0xE0, 0, 0, 0, 1, 0]);
        assert_eq!(&cr[7..], &[0xC0, 1, 10, 0xC1, 2, 1, 0, 0xC2, 2, 1, 2]);
        assert_eq!(size_of(10), 1024);
        assert_eq!(size_of(2), 128, "clamped up");
        assert_eq!(size_of(20), 8192, "clamped down");
    }

    #[test]
    fn what_is_not_class_0_is_refused() {
        assert_matches!(decode(&[]), Err(_), "empty");
        assert_matches!(decode(&[9, 0xF0, 0x80]), Err(_), "LI past the end");
        assert_matches!(decode(&[2, 0x70, 0]), Err(_), "AK is class 2");
        assert_matches!(
            decode(&[3, 0xF0, 0, 0]),
            Err(_),
            "DT with a sequence number"
        );
        assert_matches!(decode(&[6, 0xE0, 0, 0, 0, 1, 0x20]), Err(_), "class 2");
        assert_matches!(
            decode(&[8, 0xE0, 0, 0, 0, 1, 0, 0xC1, 5]),
            Err(_),
            "runs off"
        );
        assert!(!decode(&[3, 0xE0, 0, 0]).expect_err("short").retryable);
    }

    #[test]
    fn a_tsap_or_a_header_over_what_its_length_counts_is_refused_not_cut() {
        // Until 2026-12-09 a TSAP over 255 bytes was cut to 255, and a
        // header over 255 said 255 while it held more.
        let long = Connect {
            src_tsap: &[1; 256],
            ..connect()
        };
        assert_matches!(encoded(&Tpdu::ConnectRequest(long)), Err(_), "a TSAP");
        let both = Connect {
            src_tsap: &[1; 200],
            dst_tsap: &[2; 200],
            ..connect()
        };
        let refused = encoded(&Tpdu::ConnectConfirm(both)).expect_err("a header");
        assert!(!refused.retryable);
        let brim = Connect {
            src_tsap: &[1; 121],
            dst_tsap: &[2; 121],
            ..connect()
        };
        let cc = encoded(&Tpdu::ConnectConfirm(brim)).expect("at the brim");
        assert_eq!(cc[0], 255);
        assert_eq!(decode(&cc).expect("decode"), Tpdu::ConnectConfirm(brim));
    }
}

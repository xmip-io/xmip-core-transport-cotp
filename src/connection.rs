//! One ISO transport connection: the handshake that opens it, messages
//! segmented into DT TPDUs on the way out and reassembled on the way in, and
//! the DR that closes it.
//!
//! Class 0 has no flow control, no acknowledgement and no sequence numbers —
//! TCP underneath does all of that — so a connection is a pair of TSAPs, a
//! negotiated TPDU size, and the EOT bit that says where one message ends
//! and the next begins.

use std::io::BufReader;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use codec::hex;
use net::{MAX_BODY, ceiling};
use transport::deadline::Within;
use transport::error::{Result, protocol_error};
use transport::pool::{Pooled, alive};
use transport::socket;

use crate::tpdu::{self, Connect, Tpdu};
use crate::tpkt;

/// A connected pair of TSAPs and what they agreed on: read within each turn
/// where a Receive Location serves it, as its socket says where none does.
#[derive(Debug)]
pub struct Connection {
    reader: BufReader<Within>,
    writer: TcpStream,
    peer: SocketAddr,
    local_tsap: Vec<u8>,
    remote_tsap: Vec<u8>,
    /// The TPDU size this side proposes, or accepts at most, as the power
    /// of two of its bytes.
    size_code: u8,
    tpdu_size: usize,
    /// The TPDU last read, its buffer kept for the next.
    read: Vec<u8>,
    /// The frame last written, its buffer kept for the next.
    written: Vec<u8>,
}

impl Connection {
    /// Call `address` from `local_tsap` to `remote_tsap`, proposing 2^`size_code`
    /// as the TPDU size, and take the confirm.
    ///
    /// # Errors
    /// Where the peer could not be reached, refused with DR, or answered CR
    /// with anything but CC.
    pub fn connect(
        address: &str,
        local_tsap: &[u8],
        remote_tsap: &[u8],
        size_code: u8,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        let stream = socket::connect_tcp(address, timeout)?;
        let peer = stream
            .peer_addr()
            .map_err(|e| transport::error::classify("reading the peer address", &e))?;
        let (reader, writer) = Within::new(stream).split()?;
        let mut connection = Self {
            reader,
            writer,
            peer,
            local_tsap: local_tsap.to_vec(),
            remote_tsap: remote_tsap.to_vec(),
            size_code,
            tpdu_size: tpdu::size_of(size_code),
            read: Vec::new(),
            written: Vec::new(),
        };
        connection.write(&Tpdu::ConnectRequest(Connect {
            src_ref: 1,
            dst_ref: 0,
            size_code,
            src_tsap: local_tsap,
            dst_tsap: remote_tsap,
        }))?;
        match read_tpdu(&mut connection.reader, &mut connection.read)? {
            Some(Tpdu::ConnectConfirm(confirm)) => {
                connection.tpdu_size = tpdu::size_of(confirm.size_code.min(size_code));
            }
            Some(Tpdu::Disconnect { reason }) => {
                return Err(protocol_error(format!(
                    "the peer refused the connection, reason {reason:#04x}"
                )));
            }
            _ => return Err(protocol_error("the peer did not answer CR with CC")),
        }
        Ok(connection)
    }

    /// Accept one caller on `listener` and answer its CR with CC, settling on
    /// the smaller of its size and 2^`size_code`, as a far end does.
    ///
    /// # Errors
    /// Where the connection could not be accepted, or closed or did not open
    /// with CR.
    pub fn accept(
        listener: &TcpListener,
        size_code: u8,
        timeout: Option<Duration>,
    ) -> Result<Self> {
        let (stream, peer) = socket::accept_tcp(listener, timeout)?;
        let mut connection = Self::accepted(Within::new(stream), peer, size_code)?;
        if !connection.confirm()? {
            return Err(protocol_error("the caller closed before its CR"));
        }
        Ok(connection)
    }

    /// The called side of a connection a caller opened from `peer`, at most
    /// 2^`size_code` a TPDU, its CR not yet read ([`Connection::confirm`]).
    ///
    /// # Errors
    /// Where the connection could not be cloned for its writes.
    pub fn accepted(stream: Within, peer: SocketAddr, size_code: u8) -> Result<Self> {
        let (reader, writer) = stream.split()?;
        Ok(Self {
            reader,
            writer,
            peer,
            local_tsap: Vec::new(),
            remote_tsap: Vec::new(),
            size_code,
            tpdu_size: tpdu::size_of(size_code),
            read: Vec::new(),
            written: Vec::new(),
        })
    }

    /// Read the caller's CR and answer it with CC, settling on the smaller
    /// of its TPDU size and this side's: `false` where it closed before
    /// saying anything — a poke, not a caller.
    ///
    /// # Errors
    /// Where the connection broke, or the caller did not open with CR: it is
    /// answered with DR.
    pub fn confirm(&mut self) -> Result<bool> {
        let request = match read_tpdu(&mut self.reader, &mut self.read)? {
            Some(Tpdu::ConnectRequest(request)) => request,
            None => return Ok(false),
            Some(_) => {
                // What the caller sent after its first TPDU is unread, and
                // a bare drop would reset the DR away.
                let refusal = Tpdu::Disconnect { reason: 0x80 };
                write_tpdu(&mut self.writer, &mut self.written, &refusal)?;
                socket::finish(&self.writer)?;
                return Err(protocol_error("the caller did not open with CR"));
            }
        };
        let size_code = request.size_code.min(self.size_code);
        self.tpdu_size = tpdu::size_of(size_code);
        request.src_tsap.clone_into(&mut self.remote_tsap);
        request.dst_tsap.clone_into(&mut self.local_tsap);
        let confirm = Tpdu::ConnectConfirm(Connect {
            src_ref: 2,
            dst_ref: request.src_ref,
            size_code,
            src_tsap: request.dst_tsap,
            dst_tsap: request.src_tsap,
        });
        write_tpdu(&mut self.writer, &mut self.written, &confirm)?;
        Ok(true)
    }

    /// The socket the connection is, for its readiness.
    #[must_use]
    pub const fn socket(&self) -> &TcpStream {
        &self.writer
    }

    /// Whether a TPDU already read waits in this side's buffer.
    #[must_use]
    pub fn buffered(&self) -> bool {
        !self.reader.buffer().is_empty()
    }

    /// The far end's address.
    #[must_use]
    pub const fn peer(&self) -> SocketAddr {
        self.peer
    }

    /// This side's TSAP.
    #[must_use]
    pub fn local_tsap(&self) -> &[u8] {
        &self.local_tsap
    }

    /// The far end's TSAP.
    #[must_use]
    pub fn remote_tsap(&self) -> &[u8] {
        &self.remote_tsap
    }

    /// The TPDU size settled on.
    #[must_use]
    #[cfg(test)]
    const fn tpdu_size(&self) -> usize {
        self.tpdu_size
    }

    /// Where a message on this connection came from, as an origin URI:
    /// `cotp://peer?src-tsap=0100&dst-tsap=0102` — the peer's TSAP first,
    /// then this side's, as a CR from the peer would name them.
    #[must_use]
    pub fn origin(&self) -> String {
        format!(
            "cotp://{}?src-tsap={}&dst-tsap={}",
            self.peer,
            hex::encode(&self.remote_tsap),
            hex::encode(&self.local_tsap)
        )
    }

    /// Send one message, in as many DT segments as the TPDU size takes.
    ///
    /// # Errors
    /// Where the peer went away.
    pub fn send_data(&mut self, bytes: &[u8]) -> Result<()> {
        let segment = self
            .tpdu_size
            .checked_sub(tpdu::DT_HEADER)
            .filter(|&segment| segment > 0)
            .ok_or_else(|| protocol_error("a TPDU size that holds no data"))?;
        let mut chunks = bytes.chunks(segment).peekable();
        if chunks.peek().is_none() {
            return self.write(&Tpdu::Data {
                last: true,
                payload: &[],
            });
        }
        while let Some(chunk) = chunks.next() {
            self.write(&Tpdu::Data {
                last: chunks.peek().is_none(),
                payload: chunk,
            })?;
        }
        Ok(())
    }

    /// The next whole message, or `None` when the peer disconnected or closed
    /// between messages.
    ///
    /// # Errors
    /// A connection that breaks mid-message, a TPDU that is not data, or a
    /// message over [`MAX_BODY`].
    pub fn next_data(&mut self) -> Result<Option<Vec<u8>>> {
        self.data_within(MAX_BODY)
    }

    /// [`Connection::next_data`], under `most` bytes.
    fn data_within(&mut self, most: usize) -> Result<Option<Vec<u8>>> {
        let mut message = Vec::new();
        loop {
            match self.read()? {
                Some(Tpdu::Data { last, payload }) => {
                    let gathered = message.len().saturating_add(payload.len());
                    ceiling::within(gathered, most, "Xmip reads in one COTP message")?;
                    message.extend_from_slice(payload);
                    if last {
                        return Ok(Some(message));
                    }
                }
                Some(Tpdu::Disconnect { .. }) => return Ok(None),
                None if message.is_empty() => return Ok(None),
                None => return Err(protocol_error("the peer closed mid-message")),
                Some(_) => return Err(protocol_error("a connect TPDU on an open connection")),
            }
        }
    }

    /// End the connection with DR.
    ///
    /// # Errors
    /// Where the peer had already gone.
    pub fn disconnect(mut self) -> Result<()> {
        self.write(&Tpdu::Disconnect { reason: 0 })
    }

    fn write(&mut self, tpdu: &Tpdu<'_>) -> Result<()> {
        write_tpdu(&mut self.writer, &mut self.written, tpdu)
    }

    fn read(&mut self) -> Result<Option<Tpdu<'_>>> {
        read_tpdu(&mut self.reader, &mut self.read)
    }
}

/// Write `tpdu` as one frame, built in `frame`, the buffer kept for it.
fn write_tpdu(writer: &mut TcpStream, frame: &mut Vec<u8>, tpdu: &Tpdu<'_>) -> Result<()> {
    tpkt::begin(frame);
    tpdu::encode(tpdu, frame)?;
    tpkt::send(writer, frame)
}

/// The next TPDU, read into `frame`, the buffer kept for it, and borrowing
/// from it; `None` where the peer closed between frames.
fn read_tpdu<'a>(
    reader: &mut BufReader<Within>,
    frame: &'a mut Vec<u8>,
) -> Result<Option<Tpdu<'a>>> {
    if tpkt::read_frame(reader, frame)? {
        tpdu::decode(frame).map(Some)
    } else {
        Ok(None)
    }
}

impl Pooled for Connection {
    /// While the far end has not closed the connection. A DR it sent
    /// meanwhile is read by the next exchange, which fails on it and goes
    /// again on a new connection.
    fn usable(&mut self) -> bool {
        alive(&self.writer)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn a_long_message_is_segmented_and_reassembled() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let long: Vec<u8> = (0..3000u32)
            .map(|n| u8::try_from(n % 251).expect("fits"))
            .collect();
        let sent = long.clone();
        let caller = std::thread::spawn(move || {
            let mut connection =
                Connection::connect(&address, &[1, 0], &[1, 2], 7, Some(secs(2))).expect("c");
            assert_eq!(connection.tpdu_size(), 128, "the smaller side wins");
            connection.send_data(&sent).expect("long");
            connection.send_data(b"").expect("empty");
            connection.disconnect().expect("dr");
        });
        let mut connection = Connection::accept(&listener, 10, Some(secs(2))).expect("accept");
        assert_eq!(connection.remote_tsap(), &[1, 0]);
        assert_eq!(connection.local_tsap(), &[1, 2]);
        assert!(
            connection
                .origin()
                .ends_with("?src-tsap=0100&dst-tsap=0102")
        );
        assert_eq!(connection.next_data().expect("long"), Some(long));
        assert_eq!(connection.next_data().expect("empty"), Some(Vec::new()));
        assert_matches!(connection.next_data().expect("dr"), None);
        caller.join().expect("thread");
    }

    #[test]
    fn a_message_that_never_ends_is_refused_at_the_ceiling() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let caller = std::thread::spawn(move || {
            Connection::connect(&address, &[1, 0], &[1, 2], 7, Some(secs(2)))
                .and_then(|mut connection| connection.send_data(&[7; 3000]))
        });
        let mut connection = Connection::accept(&listener, 10, Some(secs(2))).expect("accept");
        let refused = connection
            .data_within(1000)
            .expect_err("over the ceiling before its last segment");
        assert!(refused.message.contains("over the 1000"), "{refused}");
        assert!(!refused.retryable, "{refused}");
        drop(connection);
        // How the caller takes the closed connection is not what is tested.
        drop(caller.join().expect("thread"));
    }

    #[test]
    fn a_caller_that_does_not_open_with_cr_is_refused_over_what_it_sent_after() {
        // The DR is written with megabytes the caller sent after its first
        // TPDU unread, which a bare drop resets away on Windows.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address").to_string();
        let accepting =
            std::thread::spawn(move || Connection::accept(&listener, 10, Some(secs(2))).err());
        let mut head = Vec::new();
        tpkt::write_frame(&mut head, &[2, 0xF0, 0x80, b'x']).expect("dt");
        let answer = transport::unread::answered_over_unread(&address, &head, 0, |stream| {
            let mut tpdu = Vec::new();
            tpkt::read_frame(&mut BufReader::new(stream), &mut tpdu)
                .map(|read| read.then_some(tpdu))
        });
        let answer = answer.expect("the DR").expect("a frame");
        assert_eq!(answer[1], 0x80, "answered with DR");
        let error = accepting.join().expect("the far end").expect("refused");
        assert!(!error.retryable);
    }

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }
}

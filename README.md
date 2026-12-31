# xmip-core-transport-cotp

The Connection-Oriented Transport Protocol (COTP, ISO 8073) class 0 over the Transmission Control Protocol (TCP), as RFC 1006 carries it: one COTP message, a run of data transport protocol data units (TPDUs) up to the one marked end of transmission, is one Stream. A Receive Location listens, `0.0.0.0:102` the standard port, and hands each message up whole; a Send Location connects, delivers one message and disconnects. It is the carrier Siemens S7 and the Manufacturing Message Specification (MMS) of IEC 61850 ride on. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

RFC 1006's TPKT puts a four-byte frame around each TPDU so a TCP byte stream carries packets; class 0 above it adds a connect handshake naming both transport service access points (TSAPs), a negotiated TPDU size, and data segmented to that size. A target is `cotp://host:102`, optionally with the query the origin URI carries, `?src-tsap=0100&dst-tsap=0102` in hex, to name the TSAPs for that one call, or a bare `host:port` using the configured ones.

A Receive Location keeps the listener its open binds (`Configured::listening`), and its callers' connections between their messages (`transport::serving::Serving`, `caller::Caller`): a peer that connects between two receives is queued and taken by the next. A connection's request is one turn and each message one more, every turn bounded whole by the node's `[tuning] receive_turn`, so a caller that stops partway is turned away and audited and the next is served (ADR-0018, amendment 2026-11-14).

A `Connection` is `transport::Pooled`, so a protocol that answers every job over it, s7comm, keeps one between sends (`transport::Pool`). A COTP Send Location itself connects per message: its receiver takes a caller's messages until the caller disconnects, and class 0 acknowledges none, so a kept connection could not tell a message that landed from one written into a closing socket.

## Acknowledgement

Acceptance is at most once (`AT_MOST_ONCE`). COTP class 0 acknowledges no data TPDU, and the caller's disconnect request ends the connection without waiting for an answer, so nobody is told how the receive cycle ended. Each message arrives whole, as its TPDUs carried it. A receive takes one message, from whichever caller sends first; what a caller sent after it waits in its kept connection for the next receive, and a stopping Location drains it as it drains what any far end already let go of (`[tuning] receive_drain`). A protocol above it that answers, such as S7 or MMS, answers in its own terms.

## Security

- **The wire.** In the clear, both ways. A Receive Location takes its senders by their address where its `accept` names the mechanism `ip` with `transport = "claimed"`: a claim, never proven, which names no Party.
- **What it presents.** Nothing. A Location naming a secret is refused as its node starts.
- **Not spoken yet.** Nothing of its own: COTP's standard defines no protection, and the protocols above it bring theirs (open problem 278).

## The declaration

`src/declaration.rs` declares the settings and the scheme `cotp`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). The default TPDU size code, `declaration::DEFAULT_SIZE_CODE`, 1024 bytes, is declared there; the code and the protocols riding on COTP, s7comm and iec-61850, take it from there.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `src_tsap` | send | optional | this side's TSAP in hex; the usual client one by default |
| `dst_tsap` | send | optional | the far end's TSAP in hex; the usual server one by default |
| `tpdu_size_code` | both | 10 | the largest TPDU proposed or accepted, as a power of two |
| `timeout` | both | optional | the wait on a peer stopped mid-message, unbounded by default |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.

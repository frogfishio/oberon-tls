# TLS · authenticated transport with explicit trust

Phase 5 · @oberon/tls is reserved. Depend on @oberon/crypto and stdlib. No reviewed TLS provider is integrated. First agree on a supported provider, version policy, certificate verifier, entropy source, memory limits and checked handle lifecycle. Keep record protection and handshake cryptography inside that provider. A simulated transport can establish API behavior only.

## Proposed client

```oberon
IMPORT T := TLS;
VAR trust: T.Trust; s: T.Session; rc: INTEGER;
BEGIN
  (* trust was loaded from an explicitly selected trust store. *)
  rc := T.OpenClient(s, trust, "api.example", 65536);
  IF rc = T.Ok THEN rc := T.Handshake(s) END
```

The caller services WantRead and WantWrite using caller-owned net buffers. Verify a concrete server name separately from the selected address. Do not accept application data before handshake success. A terminal path releases the session even if the peer disappears.

```oberon
PROCEDURE OpenClient*(VAR s: Session; trust: Trust; peerName: STRING;
                      bufferLimit: INTEGER): INTEGER;
PROCEDURE Handshake*(VAR s: Session): INTEGER;
PROCEDURE Supply*(VAR s: Session; src: ARRAY OF BYTE; start, count: INTEGER;
                  VAR consumed: INTEGER): INTEGER;
PROCEDURE Drain*(VAR s: Session; VAR dst: ARRAY OF BYTE; start, count: INTEGER;
                 VAR written: INTEGER): INTEGER;
PROCEDURE Close*(VAR s: Session): INTEGER;
```

## Delivery and checks

- [ ] Establish a nonblocking provider session over memory I/O. Check support for certificate path validation, hostname and IP identity verification, server name indication, negotiated protocol, certificate time and peer authentication policy. Disable early application data initially. Return Unavailable if a required capability is missing. Never silently downgrade to plaintext.
- [ ] Use opaque identities. A session retains its trust snapshot until release. A copied handle aliases the same session and becomes stale on close. Bound wire buffers, chain bytes, certificate count and handshake work. Record provider-owned allocation separately from the application byte budget. Keep keys in provider storage. No retained pointer into an Oberon stack buffer.
- [ ] Add ReadSome and WriteSome for authenticated plaintext, BeginShutdown for close notification and Close for unconditional cleanup. Commit reported progress once, even when the next step needs the opposite direction. Distinguish PeerClosed after a verified close notification from Truncated on unclean transport EOF. Outer adapters own deadlines and cancellation.
- [ ] Run a loopback test using a private test CA and a controlled verification clock. Accept a valid api.example certificate. Reject expired, not-yet-valid, unknown root, wrong hostname and IP mismatch with distinct errors. Confirm failed sessions yield no plaintext. Fragment records into one-byte pieces, stall outgoing writes and cancel during handshake. Assert all provider handles are released after repeated runs.

## Residiuum · P7

- [ ] Add OpenPinnedEd25519 as a distinct constructor requiring 32 explicit pin bytes and the expected ALPN. Use bounded memory BIOs for nonblocking TLS 1.3 only. Expose WantRead and WantWrite, preserve partial progress and capture sanitized OpenSSL reasons. Check the Ed25519 key type and compare the raw key in constant time before exposing application data. Export 32 bytes using EXPORTER-Channel-Binding without context into caller-owned mutable storage. Test wrong key, wrong type, ALPN mismatch, TLS 1.2 refusal and positive heap_auth against the testkit. Never select pinned trust automatically. Keep PKI expiry and hostname tests.

See the [dependency gates](../oberon-ecosystem/specifications/RESIDIUUM.md).

# TLS · authenticated transport with explicit trust

Phase 5 · @oberon/tls is reserved. Depend on native @oberon/crypto and stdlib. Implement the protocol and trust checks in Oberon. Only checked platform operations cross the host boundary. An independent TLS implementation may act as a test peer. A simulated transport establishes API behaviour only.

## State

Done, without a key exchange and signatures: the record layer, key schedule,
messages and client state machine, as TLS.Records, TLS.Schedule, TLS.Messages and
TLS, with TLS.Status under them. TLS.Pinned is the first way to trust. It has its
policy but answers Unavailable, because `@oberon/crypto` lacks what it needs. The
design below is the original one. Where it differs from the code, the code follows
later rules: no managed handles or stored buffers, arrays and WINDOW in place of
start and count, and one module for each way to trust.

What Crypto has to provide, in the order in which it unlocks the rest:

1. **X25519**, and secret random bytes. `PublicKey(secret, VAR public)`,
   `Shared(secret, peer, VAR shared): BOOLEAN`, all 32 bytes in arrays of the
   caller's. FALSE and zeros when the result is all zeros (RFC 7748 6.1). No
   branch or index depends on the secret, and working values are wiped. A
   procedure that fills an array with random bytes and says when it cannot, for
   the client's random, its session identifier and its secret. Then
   TLS.Pinned.OpenEd25519 can write the first message and answer NeedSecret.
2. **Ed25519 Verify**`(public, message, signature): BOOLEAN`, strict as RFC 8032
   5.1.7 has it: 32 and 64 bytes, S below the order, no non-canonical points.
   The message is the 130 or 146 bytes of SignedContent. Then a pinned server
   that shows a bare public key (RFC 7250) can be connected to.
3. **The public key in an X.509 certificate**: the range of the
   SubjectPublicKeyInfo in a DER certificate, with everything around it checked
   for form. Then a pinned server with an ordinary certificate can be connected
   to, which is the Residiuum case.
4. **Certificate paths** for the module of certificate authorities: ECDSA with
   P-256 and P-384, RSA-PSS and RSA PKCS #1 v1.5 verification, X.509 path, name
   and time validation, and P-256 for the key exchange.

And within Crypto: SYSTEM.OPAQUE in Words.Mask and Words.Select, on which
TLS.Records relies to look at padding in constant time.

- [ ] After 1 to 3: OpenEd25519 takes the server's name and the work array, makes
      its keys, and Handshake answers NeedSecret and NeedPeer itself. The checks
      in TLS.Pinned stay as they are.
- [ ] After 4: TLS.Trusted, a session that knows a trust store, a host name or an
      address, and the time. The two kinds of trust never share a constructor, and
      neither is a default.
- [ ] Then loopback tests with a private authority, as below, and heap_auth
      against the testkit.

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

- [ ] Establish a nonblocking Oberon session over memory I/O. Check support for certificate path validation, hostname and IP identity verification, server name indication, negotiated protocol, certificate time and peer authentication policy. Disable early application data initially. Return Unavailable if a required capability is missing. Never silently downgrade to plaintext.
- [ ] Use opaque identities. A session retains its trust snapshot until release. A copied handle aliases the same session and becomes stale on close. Bound wire buffers, chain bytes, certificate count and handshake work. Record session allocation separately from the application byte budget. Keep keys in native Crypto-owned storage. No retained pointer into an Oberon stack buffer.
- [ ] Add ReadSome and WriteSome for authenticated plaintext, BeginShutdown for close notification and Close for unconditional cleanup. Commit reported progress once, even when the next step needs the opposite direction. Distinguish PeerClosed after a verified close notification from Truncated on unclean transport EOF. Outer adapters own deadlines and cancellation.
- [ ] Run a loopback test using a private test CA and a controlled verification clock. Accept a valid api.example certificate. Reject expired, not-yet-valid, unknown root, wrong hostname and IP mismatch with distinct errors. Confirm failed sessions yield no plaintext. Fragment records into one-byte pieces, stall outgoing writes and cancel during handshake. Assert all session resources are released after repeated runs.

## Residiuum · P7

- [ ] Add OpenPinnedEd25519 as a distinct constructor requiring 32 explicit pin bytes and the expected ALPN. Use bounded caller-owned buffers for nonblocking TLS 1.3 only. Expose WantRead and WantWrite, preserve partial progress and report sanitised protocol and transport errors. Check the Ed25519 key type and compare the raw key in constant time before exposing application data. Export 32 bytes using EXPORTER-Channel-Binding without context into caller-owned mutable storage. Test wrong key, wrong type, ALPN mismatch, TLS 1.2 refusal and positive heap_auth against the testkit. Never select pinned trust automatically. Keep PKI expiry and hostname tests.

See the [dependency gates](../oberon-ecosystem/specifications/RESIDIUUM.md).

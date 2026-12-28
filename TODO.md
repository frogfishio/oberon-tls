# To do

What is done is in the [README](README.md).

## Connections

- [ ] `TLS`: connect, send, receive and close in single calls that wait, with one time limit.
- [ ] After 1.0.0: a `ReadSome` that waits until `due`, and has its own `events`: `Create`, `Watch` and `DataWaiting` are as easy to get wrong as `Await`.
- [ ] The messages of RFC 8448 as a further test.
- [ ] Not planned for 1.0.0: servers, resumption, early data, certificates of the client.

## Certificates

- [ ] Revocation: stapled OCSP answers first, because a handshake brings them, then CRLs.
- [ ] Certificate policies. A certificate that marks them critical is refused.
- [ ] Keys on P-521 and keys for RSA-PSS only, once `@oberon/crypto` has them.
- [ ] Name constraints on URIs. A certificate with a URI below such a constraint is refused.
- [ ] A full Unicode comparison of directory names. Now a doubt counts against the name.

## Speed

- [ ] ChaCha20 and Poly1305 in `@oberon/crypto` work byte by byte and through arrays.

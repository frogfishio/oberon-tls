# Changelog

## 1.0.0

The first release.

- `TLS.Certificates` reads X.509 certificates from PEM and DER, shows what they say, and verifies the chain of a server or a client.
- `TLS.Session` speaks TLS 1.3 as a client, without a network of its own: ALPN, a pinned Ed25519 key, the exporter, and the hybrid key agreement X25519MLKEM768.
- `TLS.Stream` is a connection with the calls of `Net.TCP`, plain or protected: from a host name in one call, through STARTTLS, or over a stream that you have.
- Your own authorities or those of the system: if yours cannot be loaded, nobody is trusted, and never the system's in their place.

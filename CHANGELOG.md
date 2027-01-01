# Changelog

## 0.1.0

- The first version: the record layer, key schedule, messages and client state
  machine of TLS 1.3. No connection can be made with it alone, because
  @oberon/crypto has no key exchange and no signatures yet. TLS.Pinned answers
  Unavailable until it does.

# Limits

Every number this library holds something to is here: a size, a count, a length,
a depth or a time. Each has the reason its users need it, and says what happens
when it is reached.

## record

- Value: 5, 64, 256, 16384, 16385, 16401, 16406, 16645, 9223372036854775807
- Why: RFC 8446 section 5: a record has a header of 5 bytes and at most 16384
  bytes of content, and grows by at most 256 when it is protected. This library
  adds the content's type and a tag of 16 bytes. RFC 8449 section 4 lets a peer
  ask for shorter records, down to 64 bytes with the type, and 16385 is no limit.
  Without a limit of yours, records are counted up to the largest INTEGER, which
  no connection reaches.
- At the limit: Writing answers InvalidArgument and the session makes another
  record. A peer that sends more is answered with Overflow.

## nonce

- Value: 12
- Why: RFC 8446 section 5.3: the nonce of all three ciphers.
- At the limit: Another length traps, because it is a mistake in the program.

## suites

- Value: 32, 48
- Why: The longest key and the longest digest among the suites of RFC 8446 B.4.
- At the limit: Nothing longer can come up.

## labels

- Value: 6, 249, 255
- Why: RFC 8446 section 7.1: a label and a context have one byte each for their
  length, and 6 bytes of the label are "tls13 ". RFC 5869 section 2.3 allows 255
  digests of output.
- At the limit: TLS.Export answers InvalidArgument. ExpandLabel traps.

## wire

- Value: 2, 3, 4, 7, 8, 16, 32, 64, 146, 1024, 32766, 65527, 65533, 65535, 65536
- Why: RFC 8446 sections 4 and 4.1.2: the header of a message, the random and the
  session identifier, and numbers and vectors whose length has two bytes, less
  what stands around them. 64 spaces begin what a server signs (4.4.3), at
  most 146 bytes, and 8
  bytes mark a downgrade (4.1.3). 1024 sets of 64 have a bit for each of 65536
  extensions.
- At the limit: Writing answers InvalidArgument. What is read cannot be longer.

## names

- Value: 63, 253, 255
- Why: A DNS name has at most 253 characters and a label 63 (RFC 1035 section
  2.3.4). The name of a protocol has its length in one byte (RFC 7301).
- At the limit: ValidName is FALSE, and AddProtocol and WriteClientHello answer
  InvalidArgument.

## key-use

- Value: 2, 23726566
- Why: RFC 8446 section 5.5: 2^24.5 full records are safe under one key of
  AES-GCM. ChaCha20-Poly1305 has no such limit, and gets the same. The
  least is 2, because the message that changes a key is a record itself.
- At the limit: The session changes its own key first, and asks the peer to change
  its. SetKeyLimit makes that sooner. TLS.Records stops at a limit of yours with
  Exhausted.

## session

- Value: 2, 8, 16, 16453
- Why: An alert has 2 bytes. What can wait to be sent at once: one full record behind a key update, a
  close and an alert. An answer to a request for a certificate has 8 bytes, and a
  second ClientHello two headers more than the first.
- At the limit: WriteSome answers WantWrite until that is drained. A handshake
  that needs more work answers NoSpace, and Needed says how much.

## ed25519

- Value: 12, 32, 44
- Why: RFC 8032 section 5.1.5: a public key has 32 bytes. RFC 8410 section 4 puts
  12 before it.
- At the limit: Another length is InvalidArgument for a pin, and WrongKeyType for
  a key.

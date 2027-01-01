# TLS for Oberon

The protocol of a TLS 1.3 client ([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)),
in Oberon alone: the record layer, the key schedule, the messages, and the
handshake as a state machine that you feed bytes and take bytes from. It opens no
socket, reads no clock and allocates nothing.

**It cannot connect to a server yet.** A handshake needs a key exchange (X25519)
and the check of a signature (Ed25519, or whatever the server's certificate has),
and `@oberon/crypto` has neither so far. Where one of them
is needed the handshake stops and asks, and `TLS.Pinned`, the module meant for
programs, ends with `TLS.Unavailable`. It never pretends, and it never falls back
to plaintext or to an older TLS.

What you can use today:

- **Decrypt captured TLS 1.3 traffic** from the secrets in a key log, or make and
  open protected records in a protocol of your own: `TLS.Records` and
  `TLS.Schedule`.
- **Read and judge handshake messages**: `TLS.Messages`.
- **Drive a handshake with your own key exchange and trust decision**: `TLS`.
  Read [Who is there](#who-is-there) first.

Only TLS 1.3, only the client, no early data, no session resumption, no client
certificates.

## Getting started

You need Oberon 1.3 or later, because the library and its callers use `WINDOW`.

The commands below use a Unix shell. Gritpack shows you the
[Oberon](https://oberonlang.org) compiler licence and asks you to accept it.

```sh
curl -fsSL https://get.gritpack.org/install/gritpack | sh
export PATH="$HOME/.frogfish/gritpack/bin:$PATH"
gritpack install oberon
oberon new demo
cd demo
gritpack add @oberon/tls '=0.1.0'
gritpack add @oberon/crypto '=0.1.0'
gritpack add @oberon/stdlib '=1.0.0'
```

Put this in `src/main.ob`. It decrypts one direction of a captured connection.

```oberon
MODULE Main;
(* Decrypt one direction of a captured TLS 1.3 connection, whose secret a
   program under test wrote to its key log. This is what a protocol analyser
   does. The capture is the client's data in RFC 8448 section 3. *)
IMPORT TLS, Records := TLS.Records, Schedule := TLS.Schedule, Bytes, IO, C := IO.Console, Text;

CONST
  Suite = Schedule.Aes128GcmSha256;
  Secret = "9e40646ce79a7f9dc05af8889bce6552"
    + "875afa0b06df0087f792ebb7c17504a5";
  Capture = "1703030043a23f7054b62c94d0affafe8228ba55cbefacea42f914aa66bcab3f2b98"
    + "19a8a5b46b395bd54a9a20441e2b62974e1f5a6292a2977014bd1e3deae63aeebb21"
    + "694915e41703030013c9872760655666b74d7ff1153efd6db6d0b0e3";

VAR
  capture, plain: ARRAY 256 OF BYTE; secret: ARRAY 32 OF BYTE;

PROCEDURE Print(line: STRING);
BEGIN ASSERT(C.PrintLine(line) = IO.Ok) END Print;

(* The bytes that hexadecimal digits stand for, and how many. *)
PROCEDURE Decode(hex: STRING; VAR dst: ARRAY OF BYTE): INTEGER;
VAR i, at, digit: INTEGER;
BEGIN
  FOR i := 0 TO LEN(hex) - 1 DO
    ASSERT(Text.ParseIntBase(STR(hex[i]), 16, digit, at) = 0);
    IF ODD(i) THEN dst[i DIV 2] := dst[i DIV 2] + digit ELSE dst[i DIV 2] := 16 * digit END
  END
  RETURN LEN(hex) DIV 2
END Decode;

(* Prints the records of stream: whether it ends as a connection should. *)
PROCEDURE Show(VAR reader: Records.Reader; stream: ARRAY OF BYTE): BOOLEAN;
VAR at, size, type, count, status: INTEGER; closed: BOOLEAN;
BEGIN
  at := 0; status := TLS.Ok; closed := FALSE;
  WHILE (status = TLS.Ok) & ~closed & (at < LEN(stream)) DO
    status := Records.Need(reader, WINDOW(stream, at, LEN(stream) - at), size);
    IF (status = TLS.Ok) & ~Bytes.ValidRange(LEN(stream), at, size) THEN status := TLS.Truncated END;
    IF status = TLS.Ok THEN status := Records.Read(reader, WINDOW(stream, at, size), plain, type, count) END;
    IF status = TLS.Ok THEN
      at := at + size;
      IF type = Records.ApplicationData THEN
        Print("data, " + Text.FromInt(count) + " bytes, from " + Text.FromInt(plain[0]) + " to " + Text.FromInt(plain[count - 1]))
      ELSIF (type = Records.Alert) & (count = 2) THEN closed := plain[1] = 0; Print("alert " + Text.FromInt(plain[1]))
      ELSE Print("a record of type " + Text.FromInt(type))
      END
    END
  END;
  IF status # TLS.Ok THEN Print("stopped at byte " + Text.FromInt(at) + ", status " + Text.FromInt(status)) END
  RETURN closed
END Show;

PROCEDURE main(): INTEGER;
VAR traffic: Schedule.Traffic; keys: Schedule.RecordKeys; reader: Records.Reader; size, i: INTEGER;
BEGIN
  size := Decode(Capture, capture); i := Decode(Secret, secret);
  Schedule.Load(traffic, Suite, secret);
  FOR i := 0 TO 1 DO
    Records.ResetReader(reader);
    Schedule.RecordKey(traffic, keys); Records.ProtectReader(reader, keys.key, keys.iv);
    IF Show(reader, WINDOW(capture, 0, size)) THEN Print("closed in order") ELSE Print("not closed in order") END;
    capture[20] := (capture[20] + 1) MOD 256          (* and once more, with one byte changed *)
  END;
  Records.ResetReader(reader); Schedule.Wipe(traffic)
  RETURN 0
END main;
END Main.
```

`oberon run` prints:

```text
data, 50 bytes, from 0 to 49
alert 0
closed in order
stopped at byte 0, status 21
not closed in order
```

The second time one byte was changed, and 21 is `TLS.BadRecord`.

## Records

```oberon
PROCEDURE ResetReader*(VAR r: Reader);
PROCEDURE ProtectReader*(VAR r: Reader; VAR key: Aead.Key; iv: ARRAY OF BYTE);
PROCEDURE Need*(VAR r: Reader; start: ARRAY OF BYTE; VAR size: INTEGER): INTEGER;
PROCEDURE Read*(VAR r: Reader; record: ARRAY OF BYTE; VAR plain: ARRAY OF BYTE;
                VAR type, count: INTEGER): INTEGER;
PROCEDURE Opened*(VAR r: Reader): INTEGER;

PROCEDURE ResetWriter*(VAR w: Writer);
PROCEDURE ProtectWriter*(VAR w: Writer; VAR key: Aead.Key; iv: ARRAY OF BYTE);
PROCEDURE Size*(VAR w: Writer; type, count, padding: INTEGER): INTEGER;
PROCEDURE Write*(VAR w: Writer; type: INTEGER; content: ARRAY OF BYTE; padding: INTEGER;
                 first: BOOLEAN; VAR dst: ARRAY OF BYTE; VAR used: INTEGER): INTEGER;
PROCEDURE Written*(VAR w: Writer): INTEGER;
```

`TLS.Records` handles one record at a time. Start every **`Reader`** with
**`ResetReader`**. **`Need`** looks at the first bytes of a stream and says how
long the record is, or `Header` (5) while there are too few bytes to know. That
length came from the peer: check it with `Bytes.ValidRange` against what you have
before you make a `WINDOW` of it, as the example does, because a window outside
the array stops the program. **`Read`** then opens exactly one whole record into
`plain`, for which `MostSize` (16385) bytes are always enough. `type` is
`ChangeCipherSpec`, `Alert`, `Handshake` or `ApplicationData`, and `count` how
many bytes of `plain` are its content.

**`ProtectReader`** says that records are encrypted from now on. They must then
come in the order they were made: a record that was changed, left out, repeated or
exchanged is `BadRecord`. After any refusal except `NoSpace` and
`InvalidArgument`, `type` and `count` are 0 and `plain` holds nothing of the
record. Those two change nothing.

A **`Writer`** is the same the other way round. **`Write`** appends one record to
`dst` from `used` on, and **`Size`** says how long that will be, at most
`MaxWritten`. `padding` hides how long the content is behind that many zeros.
`first` is for the first ClientHello only, whose header has another version. When
it refuses, `dst` and `used` stay as they were.

**`Opened`** and **`Written`** count the records under the present key. Set the
field `records` of either to stop at a number: then the answer is `Exhausted`.
The field `size` is the longest content, type and padding of one record. It may
be `LeastSize` (64) to `MostSize`. The longest content is `MaxContent` (16384)
and the longest record a peer may send `MaxRecord`.

## Keys

```oberon
PROCEDURE Load*(VAR t: Traffic; suite: INTEGER; secret: ARRAY OF BYTE);
PROCEDURE RecordKey*(VAR t: Traffic; VAR keys: RecordKeys);
PROCEDURE Update*(VAR t: Traffic);
PROCEDURE Wipe*(VAR s: Secret);
PROCEDURE HashSize*(suite: INTEGER): INTEGER;
PROCEDURE Supported*(suite: INTEGER): BOOLEAN;
```

`TLS.Schedule` has the three suites `Aes128GcmSha256`, `Aes256GcmSha384` and
`ChaCha20Poly1305Sha256`, by their numbers in TLS. **`Supported`** tells whether a
number is one of them, and **`HashSize`** how long its secrets are, 32 or 48
bytes, at most `MaxHash`.

A **`Traffic`** secret protects one direction. **`Load`** makes one from a line of
a key log, such as `CLIENT_TRAFFIC_SECRET_0`. **`RecordKey`** gives the `key` and
the `iv` (of `NonceSize` bytes) in a **`RecordKeys`**, for one call of
`ProtectReader` or `ProtectWriter`, which takes the key over and wipes it there.
Ask again for a second reader. **`Update`** goes on to the next secret when the
peer sends a KeyUpdate message. **`Wipe`** clears a secret of any kind.

The rest is the whole schedule of RFC 8446 section 7, in the order a handshake
uses it:

```oberon
PROCEDURE Begin*(VAR t: Transcript);
PROCEDURE Add*(VAR t: Transcript; message: ARRAY OF BYTE);
PROCEDURE Choose*(VAR t: Transcript; suite: INTEGER);
PROCEDURE Retry*(VAR t: Transcript);
PROCEDURE Digest*(VAR t: Transcript; VAR digest: ARRAY OF BYTE);
PROCEDURE Forget*(VAR t: Transcript);

PROCEDURE Start*(VAR k: Keys; suite: INTEGER);
PROCEDURE Agree*(VAR k: Keys; shared, digest: ARRAY OF BYTE; VAR client, server: Traffic);
PROCEDURE Finish*(VAR k: Keys; digest: ARRAY OF BYTE; VAR client, server: Traffic;
                  VAR exporter: Exporter);
PROCEDURE Finished*(VAR t: Traffic; digest: ARRAY OF BYTE; VAR out: ARRAY OF BYTE);
PROCEDURE CheckFinished*(VAR t: Traffic; digest, received: ARRAY OF BYTE): BOOLEAN;
PROCEDURE Export*(VAR e: Exporter; label, context: ARRAY OF BYTE; VAR out: ARRAY OF BYTE);
PROCEDURE ExpandLabel*(VAR prk: Hkdf.Prk; label, context: ARRAY OF BYTE; VAR out: ARRAY OF BYTE);
```

A **`Transcript`** hashes the handshake: **`Begin`**, then **`Add`** for every
message, **`Choose`** when the server has named a suite, and **`Digest`** as often
as you need. **`Retry`** is for a HelloRetryRequest, before that is added, and
**`Forget`** clears it. **`Start`**, **`Agree`** and **`Finish`** turn the shared
secret into the **`Keys`** of each stage, **`Finished`** and **`CheckFinished`**
make and compare the proof at the end, and **`Export`** draws keying material from
an **`Exporter`**. **`ExpandLabel`** is the function under all of them, with a
label of 1 to `MaxLabel` bytes and a context of at most `MaxContext`. A step out
of order or an array of another length is a mistake in the program, and stops it.
**`Secret`** is what they all extend.

## Messages

`TLS.Messages` writes and reads the messages of a handshake, each as a range of
your array. **`Need`** says how long a message is from its first four bytes
(`Header`). **`ReadClientHello`**, **`ReadServerHello`**,
**`ReadEncryptedExtensions`**, **`ReadCertificateRequest`**,
**`ReadCertificate`**, **`ReadCertificateVerify`** and **`ReadFinished`** check
the form of a message, and that it is a possible answer to the **`Offer`** in the
ClientHello. An answer other than `Ok` leaves the results alone. What they find is
in a **`Hello`**, an **`Agreed`** and ranges. **`NextCertificate`** takes the
entries off a certificate list one by one.

**`WriteClientHello`** makes the message a client begins with:

```oberon
PROCEDURE WriteClientHello*(random, session: ARRAY OF BYTE; suites, groups, schemes: ARRAY OF INTEGER;
                            share, name, protocols: ARRAY OF BYTE; rawKeys: BOOLEAN;
                            VAR dst: ARRAY OF BYTE; VAR used: INTEGER): INTEGER;
```

`random` is `RandomSize` (32) bytes that nobody can guess, and `session` either 32
more or empty. `groups` are `X25519`, `Secp256r1` and `Secp384r1`, and `share` is your
public key for the first of them. `schemes` are the signatures you can check:
`Ed25519`, `EcdsaSecp256r1Sha256`, `EcdsaSecp384r1Sha384`, `RsaPssRsaeSha256`,
`RsaPssRsaeSha384`, `RsaPssRsaeSha512`. `name` is a DNS name of at most `MaxName`
bytes, which **`ValidName`** checks, or empty. Build `protocols` with
**`AddProtocol`**, whose names have at most `MaxProtocol` bytes. `rawKeys` offers
to take a bare public key instead of a certificate
([RFC 7250](https://www.rfc-editor.org/rfc/rfc7250)).

**`WriteSecondHello`**, **`WriteFinished`** and **`SignedContent`** make what the
session sends and checks later. The message types are `ClientHello`,
`ServerHello`, `NewSessionTicket`, `EncryptedExtensions`, `Certificate`,
`CertificateRequest`, `CertificateVerify`, `Finished` and `KeyUpdate`.

## A session

```oberon
PROCEDURE Start*(VAR s: Session; work: ARRAY OF BYTE; size: INTEGER): INTEGER;
PROCEDURE Handshake*(VAR s: Session; VAR work: ARRAY OF BYTE): INTEGER;
PROCEDURE Supply*(VAR s: Session; src: ARRAY OF BYTE; VAR used: INTEGER): INTEGER;
PROCEDURE Pending*(VAR s: Session): INTEGER;
PROCEDURE Drain*(VAR s: Session; VAR dst: ARRAY OF BYTE; VAR count: INTEGER);
PROCEDURE EndInput*(VAR s: Session);
PROCEDURE ReadSome*(VAR s: Session; VAR dst: ARRAY OF BYTE; VAR count: INTEGER): INTEGER;
PROCEDURE WriteSome*(VAR s: Session; src: ARRAY OF BYTE; VAR count: INTEGER): INTEGER;
PROCEDURE BeginShutdown*(VAR s: Session): INTEGER;
PROCEDURE Close*(VAR s: Session);
```

A **`Session`** is a variable of yours, of about 50 KB. Never copy one: the copy
would use the same nonces again. **`Start`** begins with a ClientHello in the
first `size` bytes of `work`, and `work` is then the handshake's until that is
done: pass the same bytes each time. **`Close`** wipes everything.

Call **`Handshake`** until it answers `Ok`, and do what it asks for in between:

| Answer | Do this |
|---|---|
| `WantWrite` | Take bytes out with **`Drain`** and send them. **`Pending`** says how many wait |
| `WantRead` | Receive bytes and put them in with **`Supply`**, cut anywhere. `used` may be less than you gave: call again with the rest |
| `NoSpace` | `work` is too short for the server's certificates. Copy it into one of **`Needed`** bytes and go on with that |
| `NeedShare` | The server wants a key of another group. **`Share`** says which, and **`Retry`** takes your public key |
| `NeedSecret` | **`Share`** gives the server's public key. Compute the shared secret, give it to **`Agree`**, and wipe yours |
| `NeedPeer` | Decide [who is there](#who-is-there) |

Data can neither come nor go before `Ok`. Then **`ReadSome`** gives at least one
byte with `Ok`, or says `WantRead`. **`WriteSome`** makes one record of as much as
fits and says `count`. `WantWrite` means that the one before has to be drained first.
Look at `Pending` after reading too, because the peer can ask for an answer.

**A connection ends in one of two ways, and they are not the same.** `PeerClosed`
from `ReadSome` means the peer said that this was all. When your socket ends, call
**`EndInput`**: without that word from the peer `ReadSome` then answers
`Truncated`, and somebody may have cut the rest off. **`BeginShutdown`** says it
for your side. Drain, and go on reading until `PeerClosed`.

Everything from `Unavailable` on is a failure. It ends the session, wipes its
secrets, and every later call answers the same. Drain what is `Pending`, because
the peer should get the alert. **`Alert`** is its number, or that of the one the
peer sent (`PeerAlert`), or -1.

| Failure | Meaning |
|---|---|
| `Truncated` | The transport ended without a close from the peer |
| `BadRecord` | A record was changed, or is not the next one |
| `Overflow`, `Malformed`, `Unexpected` | Too long, of the wrong form, or out of place |
| `Illegal`, `Unsolicited`, `Missing` | An answer that does not fit what was offered |
| `Version`, `Downgrade` | The server speaks an older TLS, or somebody made it do so |
| `BadFinished` | The handshake was changed on its way |
| `Exhausted` | As many records under one key as are allowed |
| `BadSignature`, `WrongKeyType`, `WrongKey`, `WrongProtocol`, `NotTrusted` | Said by whoever decides about the peer |
| `Unavailable` | Something needed does not exist here |

`NotReady` and `InvalidArgument` are mistakes in the call. They change nothing and
end nothing. `TLS.Status` has the same names for programs that use a lower layer
alone, with **`Failed`**, which tells a failure from the rest, and **`AlertFor`**.

Also there: **`Protocol`** and **`Suite`** say what was agreed. **`Export`** gives
both ends the same keying material, for instance the channel binding of
[RFC 9266](https://www.rfc-editor.org/rfc/rfc9266) with the label
`"EXPORTER-Channel-Binding"::bytes`, an empty context and 32 bytes.
**`SetPadding`** hides the length of what you write. Keys change by themselves
before `KeyRecords` records, sooner with **`SetKeyLimit`**, and at once with
**`UpdateKeys`**.

## Who is there

At `NeedPeer` the handshake is encrypted, but nobody knows with whom.
**`GetPeer`** fills a **`Peer`** with the certificates, the signature and its
scheme, and **`SignedContent`** gives the bytes the signature must cover, at most
`MaxSigned`. **`AcceptPeer`** says that both of these hold:

1. the signature is right for those bytes, under the key of the first certificate;
2. that key belongs to the server you mean to talk to.

**If you call `AcceptPeer` without both checks, anybody between you and the server
reads and changes everything, and nothing will tell you.** The library cannot find
out that you did. Otherwise call **`Refuse`** with the reason, such as `WrongKey`.

Programs should not have to decide this, so each way to trust is a module of its
own that does it for them. None is chosen for you. So far there is one:

```oberon
IMPORT Pinned := TLS.Pinned;

PROCEDURE OpenEd25519*(VAR s: Session; pin, protocol: ARRAY OF BYTE): INTEGER;
PROCEDURE Handshake*(VAR s: Session; VAR work: ARRAY OF BYTE): INTEGER;
PROCEDURE CheckKey*(key, pin: ARRAY OF BYTE): INTEGER;
```

`TLS.Pinned` trusts the holder of one Ed25519 key, of `KeySize` (32) bytes, and
nobody else, if it speaks `protocol`. No name and no date is looked at.
**`OpenEd25519`** answers `Unavailable` for now, before anything is sent.
**`CheckKey`** compares a public key in the form of RFC 8410 with a pin. Trust in
certificate authorities will be another module, with a host name and a time.

## Good to know

- The arrays of one call must not overlap each other or the session. Only the
  messages that `TLS.Messages` reads may.
- Secrets are wiped when they are no longer needed, and no branch and no index
  depends on one. How long a record's content is shows in how it is used.
- [LIMITS.md](LIMITS.md) has every number in the library and the reason for it.

The layers are checked against the traces of
[RFC 8448](https://www.rfc-editor.org/rfc/rfc8448) and against recorded
connections to OpenSSL's server, in which OpenSSL also did the key exchange and
the signature check that are missing here.

## Licence

MIT. The tests contain RFC 8448: see
[THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES).

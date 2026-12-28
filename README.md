# @oberon/tls

TLS 1.3 for Oberon-07z, as a client, and X.509 certificates: is this server the one that you wanted to talk to?

- **TLS 1.3 only, and only the client side.** A server that has nothing newer than TLS 1.2 gives `OldProtocol`.
- **Revocation is not checked.** A certificate that its issuer has called back is accepted here until it expires.
- It was checked on macOS arm64.

- `TLS.Stream` is a connection, plain or protected, that is used like one of `Net.TCP`.
- `TLS.Session` is the protocol without a network: you carry the bytes.
- `TLS.Certificates` checks certificates and stands alone.

## Talk to one server

```oberon
MODULE Main;
(* Ask one server for its first page, over TLS, and print the answer. *)
IMPORT Stream := TLS.Stream, E := Host.Events, NS := Net.Status, Bytes, Managed := Bytes.Managed, IO, IO.Console, Text, Time;

CONST Server = "www.example.org"; Token = 1; MaxPage = 1000000;   (* bytes *)

VAR s: Stream.Stream; options: Stream.Options; report: Stream.Report; events: E.Handle; clock: Time.Clock; now, due: Time.Instant; limit: Time.Duration;
    data: ARRAY 4096 OF BYTE; all: Bytes.Range; request, page, part: BYTES; text: STRING; status, at, n: INTEGER;

PROCEDURE main(): INTEGER;
BEGIN
  Time.Now(clock, now); ASSERT(Time.Seconds(30, limit) & Time.Deadline(now, limit, due));   (* 30 seconds for everything *)
  (* options is new, so it trusts what the system trusts, until something is loaded into options.roots. *)
  status := Stream.Connect(s, Server, 443, options, due, report);
  IF status # IO.Ok THEN text := report.text
  ELSE
    (* From here on only this server can read what you send. Call Await before every step: it waits, and it says TimedOut once due
       has passed, also if the server never stops sending. *)
    ASSERT(NS.FromHost(E.Create(events)) = IO.Ok); status := Stream.Watch(events, s, Stream.Both, Token);
    IF status = Stream.DataWaiting THEN status := IO.Ok END;
    request := Text.Encode("GET / HTTP/1.0\r\nHost: " + (Server + "\r\n\r\n"));
    all.count := LEN(request); ASSERT(Managed.CopyFrom(request, all, data, 0)); at := 0;
    WHILE (status = IO.Ok) & (at < LEN(request)) DO
      status := Stream.Await(events, s, Stream.Writable, Token, due);
      IF status = IO.Ok THEN status := Stream.WriteSome(s, data, at, LEN(request) - at, n); INC(at, n) END;
      IF status = IO.WouldBlock THEN status := IO.Ok END
    END;
    WHILE (status = IO.Ok) & (LEN(page) <= MaxPage) DO
      status := Stream.Await(events, s, Stream.Readable, Token, due);
      IF status = IO.Ok THEN
        status := Stream.ReadSome(s, data, 0, LEN(data), n);
        IF n > 0 THEN ASSERT(Managed.Freeze(data, n, part) = Managed.Ok); page := page + part END;
        IF status = IO.WouldBlock THEN status := IO.Ok END
      END
    END;
    n := Stream.Close(s); n := E.Close(events);
    IF status = IO.Ok THEN text := "The page has more than " + (Text.FromInt(MaxPage) + " bytes.")
    ELSIF status # IO.End THEN text := Stream.Describe(status)             (* IO.End: the server has sent everything. *)
    ELSIF Text.Decode(page, text, at) # 0 THEN text := Text.FromInt(LEN(page)) + " bytes" END
  END;
  ASSERT(Console.PrintLine(text) = IO.Ok);
  RETURN ORD(status # IO.End)
END main;
END Main.
```

- **Who is trusted?** Those whom the system trusts. For a server with a certificate of your own, load the file of your authority before `Connect`:
  `status := Certificates.LoadFile("company.pem", options.roots, errorAt);`. Then only what you have loaded is trusted. See [Whom it trusts](#whom-it-trusts).
- **What if it is the wrong server?** `Connect` gives `NotSecure`, nothing of yours was sent, and `report.text` says why, for example: *The certificate for
  *.example.org is not valid for www.example.com.*
- **What if the server never stops?** `Await` stands before every step and looks at the clock, so the loops end after 30 seconds, and `MaxPage` bounds the memory. A loop that calls
  `Await` only after `WouldBlock` has no time limit: a server that sends faster than you read never lets it come to that.
- **What if the connection is cut?** The second loop ends with `IO.Truncated` and not with `IO.End`. Data may be missing.
- **Do you only want web pages, mail or a database?** A client that is made for it, such as `@oberon/http`, is less work.

The program is in [examples/page](examples/page/src/Main.ob).

## Install

The commands below use a Unix shell. Gritpack shows you the [Oberon](https://oberonlang.org) compiler licence and asks you to accept it.

```sh
curl -fsSL https://get.gritpack.org/install/gritpack | sh
export PATH="$HOME/.frogfish/gritpack/bin:$PATH"
gritpack install oberon
oberon new sample
cd sample
gritpack add @oberon/tls 1.0.0
gritpack add @oberon/stdlib 1.0.0
gritpack verify
oberon build . -o sample
```

Before the last command put the program above in `src/main.ob`. On Linux add `--crt -l c` to `oberon build`, since the random numbers come from the C library there. macOS needs no such flag.

## A protected connection

```oberon
Time.Now(clock, now); ASSERT(Time.Seconds(30, delay) & Time.Deadline(now, delay, due));
status := Stream.Connect(s, "www.example.org", 443, options, due, report);
IF status # IO.Ok THEN ... report.text says why ... END;
```

`Stream.Connect` looks the name up, connects, and lets the server prove who it is, all within one time limit. [examples/connect](examples/connect/src/Main.ob) is a whole
program that fetches a page: `connect www.example.org 443`. With the name of a file behind it, only the authorities in that file are trusted.

A `Stream` is used like a stream of `Net.TCP`, with the same calls and statuses, and is plain or protected. So one client can serve both.

```oberon
PROCEDURE Connect*(VAR s: Stream; host: STRING; port: INTEGER; options: Options; due: Time.Instant; VAR report: Report): INTEGER;
PROCEDURE ConnectPlain*(VAR s: Stream; host: STRING; port: INTEGER; due: Time.Instant; VAR report: Report): INTEGER;
PROCEDURE Await*(VAR events: E.Handle; VAR stream: Stream; interest, token: INTEGER; due: Time.Instant): INTEGER;

PROCEDURE Plain*(VAR s: Stream; VAR tcp: TCP.Stream): INTEGER;
PROCEDURE Secure*(VAR s: Stream; host: STRING; options: Options; unread: INTEGER): INTEGER;
PROCEDURE SecurePinned*(VAR s: Stream; key: Ed25519.PublicKey; host: STRING; options: Options; unread: INTEGER): INTEGER;
PROCEDURE Finish*(VAR stream: Stream): INTEGER;
PROCEDURE CheckRoots*(options: Options; VAR text: STRING): INTEGER;

PROCEDURE ReadSome*(VAR stream: Stream; VAR data: ARRAY OF BYTE; start, count: INTEGER; VAR n: INTEGER): INTEGER;
PROCEDURE WriteSome*(VAR stream: Stream; data: ARRAY OF BYTE; start, count: INTEGER; VAR n: INTEGER): INTEGER;
PROCEDURE ShutdownWrite*(VAR stream: Stream): INTEGER;
PROCEDURE Unsent*(stream: Stream): BOOLEAN;
PROCEDURE Close*(VAR stream: Stream): INTEGER;

PROCEDURE Watch*(VAR events: E.Handle; VAR stream: Stream; interest, token: INTEGER): INTEGER;
PROCEDURE Modify*(VAR events: E.Handle; VAR stream: Stream; interest, token: INTEGER): INTEGER;
PROCEDURE Unwatch*(VAR events: E.Handle; VAR stream: Stream): INTEGER;

PROCEDURE IsProtected*(stream: Stream): BOOLEAN;
PROCEDURE Reason*(stream: Stream): INTEGER;
PROCEDURE Explain*(stream: Stream): STRING;
```

`E` is `Host.Events`. Only the first three wait. `Protocol`, `Peer`, `Trust` and `Export` are there as well and do what they do in `TLS.Session`.

**The end.** The order for a question and its answer is: write, read the whole answer, `ShutdownWrite` until it is `Ok`, `Close`.

- **Not `ShutdownWrite` before the answer.** Many servers take it for the end of the connection and drop it, with the answer. Say the end first only if
  the protocol above asks for it, as some do for an upload.
- Not `Close` alone: what `WriteSome` has taken may still wait inside, and `Close` throws that away.

```oberon
status := Stream.ShutdownWrite(s);
WHILE status = IO.WouldBlock DO
  status := Stream.Await(events, s, Stream.Writable, Token, due);
  IF status = IO.Ok THEN status := Stream.ShutdownWrite(s) END
END;
ignored := Stream.Close(s);
```

`Unsent` tells whether `Close` would lose something now. `IO.Ok` from `ShutdownWrite` means that the system has everything, not that the server has read it.

**Writing.** The `n` bytes that `WriteSome` took are taken for good. Never offer them again, and do with the buffer what you like. OpenSSL wants the opposite.

**Waiting.** Without a loop of your own, `Await` waits for one stream. Call it before every `ReadSome` and `WriteSome`, as the program above does: only `Await` looks at the
clock, and the rules below do not matter then. With a loop of your own, watch the stream as in `Net.TCP`. Three rules:

- **An event means "try again", whatever its flags say.** What the system is told is what the stream needs next: to read it may have to send first, and to write it
  may have to receive first. The stream changes that by itself, so call `Modify` only when you want something else. A loop that reads only when the flag
  `Readable` is set can turn round for ever.
- **Read until `ReadSome` says `WouldBlock` before each wait, and look at the clock between two reads.** A server that sends faster than you read never lets it come to `WouldBlock`. What you leave unread lies decrypted in the stream, where the system does not see it. The stream makes
  an event for it, but cannot while the way to the server is full. If the server then waits for you to read, both wait for ever.
- **`Finish`, `ReadSome` and `WriteSome` say `WouldBlock` also when there is more to do.** They do one piece of work, for example check one signature, so that you can look at
  the clock. The next event comes at once, and every call gets something done.

One loop at a time may watch a stream. `Await`, too, needs an `events` that watches this stream and nothing else.

**STARTTLS.** Open with `ConnectPlain` or `Plain`, talk until the server allows the change, call `Secure`, then `Finish` until it is not `WouldBlock`. `unread`
is how many bytes you have read behind the line that allows it. Anything but 0 gives `UnreadData` and ends the connection, because anybody on the
way could have put them there. After `Secure` a stream never sends or gives anything in the clear, also when the protection failed.

### Whom it trusts

Your own authorities or those of the system, and never the system's because yours could not be loaded.

**Load straight into `options.roots`**:

```oberon
status := Certificates.LoadFile("company.pem", options.roots, errorAt);
```

| `options.roots` | Who is trusted |
|---|---|
| Nothing was ever loaded into it | What the system trusts |
| Something was loaded | These authorities and no others |
| Loading was tried, and there is none in it | Nobody. `Connect` and `Secure` give `NotSecure` with the reason `Session.NoOwnRoots`, no connection is made, and `Explain` says why loading failed |

The list itself remembers that somebody tried, and a copy of it does too. So a missing or damaged file ends in a refusal, also when the program does not look at the
status of `LoadFile`. `Certificates.Fault` gives that status later.

**`Defaults` is not needed**, but for a variable that you use again. A new one trusts the system and has no protocols already. Never call it after loading: it empties the list
and forgets that somebody tried, and then the system is trusted without a word.

Do you connect yourself and call `Secure` afterwards? Then ask `Stream.CheckRoots(options, text)` first. Otherwise a server that cannot be reached hides the wrong setting.

**What the list cannot know, say with `OwnOnly`**: when your program reads the file itself, or loads nothing because a setting is empty.

```oberon
Certificates.OwnOnly(options.roots);
IF path # "" THEN status := Certificates.LoadFile(path, options.roots, errorAt) END;
```

To trust the system as well, say so:

```oberon
status := Stream.SystemRoots(options.roots, about);   (* about.file, about.leftOut, about.text *)
IF status = Session.Ok THEN status := Certificates.LoadFile("company.pem", options.roots, errorAt) END;
```

**What the system trusts** is the first of these files that is there:

1. `/etc/ssl/cert.pem` (macOS, Alpine)
2. `/etc/ssl/certs/ca-certificates.crt` (Debian, Ubuntu, Arch)
3. `/etc/pki/tls/certs/ca-bundle.crt` (Fedora, Red Hat)
4. `/etc/ssl/ca-bundle.pem` (SUSE)

A file that is there but cannot be used ends the search, because whoever changed it must not get the trust of another file without a word. `Secure` and
`Connect` then give `NotSecure` with the reason `Session.BadRoots`, and `Explain` names the file and what is wrong with it: it may not be read, is a folder, has more
than 16 MiB, or holds no certificate or more than 1024. If none of the files is there, the reason is `Session.NoRoots`.
`Stream.SystemRoots` gives the list itself with the same two reasons, also for a `TLS.Session` of your own. It never gives `Ok` with an empty list. What it gives takes the place of what was
in the list, so call it first. A failure counts as an attempt to load: if there is nothing else in the list, nobody is trusted.

**A damaged certificate among good ones is left out**, as other libraries do, so that one bad entry does not end every connection. Nobody is trusted because of it, only
somebody less. `SystemRoots` tells how many were left out, and in which file, and `Explain` says it when a server is refused for lack of an issuer. A
file that you load yourself with `Certificates.LoadFile` is taken whole or not at all.

No environment variable changes the list of files. The file is read once for each process, by the first call that needs it. On macOS, certificates that you
added to the keychain are not in it.

### How far a time limit can be passed

`Connect` looks at `due` before every wait and between two pieces of work, however fast the server sends, and so does your loop if it calls `Await` before every step. What cannot be interrupted is one piece of work and the search for the
address of a name, which the system does. A server can choose what is dear:

| One piece of work | Longest, measured |
|---|---:|
| One signature on P-384 | 38 ms |
| One signature with RSA of 8192 bits, the largest that is accepted | 21 ms |
| 2,048 names compared with 48 constraints | 88 ms |
| 2,048 names compared with 2,048 constraints, until the search gives up with `TooMuchWork` | 77 ms |
| 600 authorities of the same name | 17 ms |

These were optimized programs on an Apple M1, with other programs running. A slower machine or a debug build takes longer, but the number of
steps stays the same. With a limit of 1 second, a server with 16 dear signatures was given up after 1,000 to 1,033 ms, and one that sends without end after 1,004 ms at most.

The whole handshake is bounded as well: at most 20 signatures of certificates, and a fixed amount of comparing. [LIMITS.md](LIMITS.md) has both.

### Addresses and copies

**Several addresses.** They are tried within the one time limit, and the first that takes the TCP connection is used. If the server there cannot prove who it is, no other
address is tried.

**Copies.** A copy of a `Stream` is the same connection. After `Close` every copy says `NotConnected`, for ever, and never reaches a later connection.

| Status | Meaning |
|---|---|
| `IO.Ok`, `IO.WouldBlock` | As in `Net.TCP` |
| `IO.End` | The server has sent everything. A plain stream says this also when it was cut, because it cannot tell |
| `IO.Truncated` | A protected connection was cut: data may be missing. See [How a connection ends](#how-a-connection-ends) |
| `IO.Closed` | `WriteSome` after `ShutdownWrite` |
| `DataWaiting` | From `Watch` and `Modify`: done, but what you want is here already |
| `TimedOut` | `due` has passed |
| `NotConnected` | There is no connection: never opened, closed, or `Connect` did not reach the server |
| `NotSecure` | The protection failed. `Reason`, or `report.reason`, has the status of `TLS.Session` and `Explain`, or `report.text`, the sentence |
| `UnreadData` | From `Secure`, see above |
| `NoMemory`, `IO.Busy`, `IO.InvalidRange` | The system refused; the variable or the stream is in use; a mistake in the call |

The others of `IO` come from the network as they are.

## Without a network of its own

`TLS.Session` takes bytes from the server with `Supply` and gives bytes for the server with `Drain`. In between you read and write your own data.

```oberon
status := Session.Open(s, "www.example.org", options, Certificates.Now());
```

`options.roots` says whom to trust, for example what `Certificates.LoadFile("/etc/ssl/cert.pem", ...)` read. `options.protocols` is for ALPN:
`"h2,http/1.1"`, the best first. Then, until you are done:

1. Send what `Drain` gives.
2. `ReadSome` until it says `Again`, and `WriteSome` what you have. Nothing passes before `Ready(s)`, which is when the server has proved who it is.
3. Receive, and `Supply` it. When the network ends, call `Cut` instead.

[tests/partner/Main.ob](tests/partner/Main.ob) does this with `Net.TCP`, in the procedure `Talk`.

```oberon
PROCEDURE Open*(VAR session: Session; host: STRING; options: Options; now: INTEGER): INTEGER;
PROCEDURE OpenPinned*(VAR session: Session; key: Ed25519.PublicKey; host: STRING; options: Options): INTEGER;
PROCEDURE Close*(VAR session: Session);

PROCEDURE Supply*(VAR session: Session; wire: ARRAY OF BYTE; start, count: INTEGER; VAR n: INTEGER): INTEGER;
PROCEDURE SupplySome*(VAR session: Session; wire: ARRAY OF BYTE; start, count: INTEGER; VAR n: INTEGER; VAR more: BOOLEAN): INTEGER;
PROCEDURE Drain*(VAR session: Session; VAR wire: ARRAY OF BYTE; start, count: INTEGER; VAR n: INTEGER): INTEGER;
PROCEDURE Sending*(session: Session): BOOLEAN;
PROCEDURE Cut*(VAR session: Session): INTEGER;

PROCEDURE Ready*(session: Session): BOOLEAN;
PROCEDURE ReadSome*(VAR session: Session; VAR data: ARRAY OF BYTE; start, count: INTEGER; VAR n: INTEGER): INTEGER;
PROCEDURE WriteSome*(VAR session: Session; data: ARRAY OF BYTE; start, count: INTEGER; VAR n: INTEGER): INTEGER;
PROCEDURE ShutdownWrite*(VAR session: Session): INTEGER;

PROCEDURE Status*(session: Session): INTEGER;
PROCEDURE Explain*(session: Session): STRING;
```

- There is no way to go on without the check of the certificate. `OpenPinned` is for a server whose Ed25519 key you know: it accepts that key and no
  other, and looks neither at names nor at dates.
- The host is a name or a numeric address. An address is checked against the certificate, but not told to the server.
- `Supply` may take fewer bytes than you gave, when data waits to be read. Read, then supply the rest.
- `SupplySome` does the same in small steps, for a program with a time limit: it returns after one key agreement or one signature. While `more` is `TRUE`,
  call it again before you wait for the network, also with `count = 0`.
- **`options.roots` must not be empty here.** A session never asks the system: `Open` gives `NoRoots`, or `NoOwnRoots` if loading failed.
- `WriteSome` takes at most `MaxText` bytes, and none while `Drain` still has something.
- `ShutdownWrite` tells the server that you have sent everything. You can still read, but many servers drop the connection at once: call it after the answer. Before `Ready` it gives the session up: the server is told, and every later call says `Closed`.
  `Close` frees everything and sends nothing.
- A copy of a `Session` is the same session. After `Close` every copy says `Closed`, also when the variable is opened again.
- After `Ready`: `Protocol`, `Cipher`, `Peer` for the certificate, and `Export` for a secret that only the two ends know.

### How a connection ends

A failure stays: every later call gives the same status, and the keys are wiped at once. `Drain` may still have an alert, which tells the server why.

| Status | Meaning | What to do |
|---|---|---|
| `Again` | Nothing can be done now | Send, receive or read first |
| `Ended` | The server said that it is done, and you have read everything | |
| `Truncated` | The connection was cut without that | See below |
| `Closed` | Not open, or `ShutdownWrite` was called | |
| `Busy` | The variable holds an open session | `Close` it first |
| `InvalidRange`, `InvalidHost`, `InvalidProtocols`, `NoRoots` | A mistake in the call. Nothing was sent | |
| `NoOwnRoots` | Your own authorities could not be loaded, or there are none. Nothing was sent | `Certificates.Fault(options.roots)` has the status |
| `NoRandom`, `NoMemory` | The system refused. Nothing was sent | |
| `NotTLS` | What answers does not speak TLS | Is it the right port? |
| `OldProtocol` | The server has no TLS 1.3 | |
| `Downgraded` | Somebody on the way tried to force an older version | |
| `NoAgreement` | No common cipher, group or signature | |
| `NotTrusted` | The certificate | `Trust` has the status of `TLS.Certificates`, `Explain` the sentence |
| `WrongKey` | Not the key for `OpenPinned` | |
| `NotAuthentic` | Something was changed on the way, or the server could not prove who it is | |
| `WrongProtocol` | The server has none of `options.protocols`, or chose one that is not among them | |
| `Refused` | The server gave up | `Alert` has its number, `Explain` its name |
| `IllegalMessage`, `TooLarge`, `TooMuch` | The server breaks the rules, or a limit | |

A server that does not know ALPN goes on without it. `Protocol` is empty then, and it is up to you whether that is enough.

**`Truncated` means that data may be missing**, and that somebody on the way may have wanted that. Some servers never say that they are done. With them, go
by what the protocol above says: read as many bytes as the `Content-Length` of an HTTP answer tells, and close. If the protocol has no length,
there is no telling a whole answer from a cut one, and this library does not hide that.

### What it speaks

- Ciphers: `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384`.
- Key agreement: X25519MLKEM768 and X25519, both offered at once, and P-256 for servers that ask for it, which costs one more round trip.
  X25519MLKEM768 stays secret as long as one of ML-KEM-768 and X25519 holds, so a recording made today is meant to stay closed even to a
  quantum computer. The server chooses; `Session.Group` tells which one it was. The first message has about 1.5 KB because of it.
- The server signs with Ed25519, ECDSA on P-256 or P-384, or RSA-PSS with SHA-256, SHA-384 or SHA-512.
- Not supported: resumption, early data, certificates of the client. A server that asks for one is told that there is none.

### What is erased

A session erases its keys, its shared secrets and all that they are made from as soon as it needs them no more, and everything with `Close`, also the text that it
still holds. After a failure the keys are erased at once.

`tests/traces` checks this on optimized programs. It runs a session with fixed random numbers and looks for every secret of it, 8 bytes in a row at
any place: on the stack after each call of `TLS.Session`, and in the whole heap, with the memory that was given back, after the handshake, after a failure and after `Close`, for `TLS.Stream` as
well. It covers the three ciphers with each of the three groups, for `TLS.Stream` without P-256, and sessions that end well, that are closed before and after each message of
the handshake, and that fail in seven ways.

What is left in memory is by itself no way in over the network. To use it, somebody must be able to read the memory of the process, on the same machine and as the same user or
as administrator, or must get hold of a core file, a swap file or a snapshot of a virtual machine. Or another mistake in the program has to send out memory that it
should not. Erasing makes the time short in which there is something to find.

The test does not cover:

- processor registers, copies that the system makes, such as swapped memory, and a dump after a crash,
- secrets in another form than their own bytes, such as the spread keys of AES, the numbers inside of ML-KEM, or pieces of less than 8 bytes,
- the stack of the calls of `TLS.Stream`, and debug builds,
- text and secrets in your own variables: what `ReadSome` and `Export` gave you is yours to erase.

### Limits of a connection

| Limit | Value | Status |
|---|---|---|
| `MaxHandshake`, bytes of messages before data can flow | 131072 | `TooLarge` |
| `MaxChain`, certificates from the server | 16 | `TooLarge` |
| `MaxCookie`, bytes in a HelloRetryRequest | 8192 | `TooLarge` |
| `MaxRecords`, records before data can flow | 1024 | `TooMuch` |
| `MaxQuiet`, records in a row that bring nothing: empty ones, tickets, key updates | 256 | `TooMuch` |
| `MaxProtocols`, characters in `options.protocols`, and 255 in each | 1024 | `InvalidProtocols` |
| `MaxText`, bytes in one record | 16384 | `IllegalMessage` |

The limits of `TLS.Certificates` below hold as well. [LIMITS.md](LIMITS.md) gives the reason for each.

## Certificates in one call

```oberon
status := Certificates.LoadFile("server.pem", chain, errorAt);
IF status = Certificates.Ok THEN status := Certificates.LoadFile("roots.pem", roots, errorAt) END;
IF status = Certificates.Ok THEN status := Certificates.Verify(chain, roots, "www.example.org", Certificates.Now()) END;
```

A whole program, with its certificates in it so that it runs as it is:

```oberon
MODULE Main;
(* Is this really the server that we wanted to talk to? *)
IMPORT Certificates := TLS.Certificates, IO, IO.Console;

CONST
  (* What the server sent, and whom we trust. Mostly they come from files: see examples/files. *)
  Server = """
    -----BEGIN CERTIFICATE-----
    MIIBTjCCAQCgAwIBAgIUARUloEdY7/hOySKNysnA6y01ofAwBQYDK2VwMCkxEDAO
    BgNVBAoMB0V4YW1wbGUxFTATBgNVBAMMDEV4YW1wbGUgUm9vdDAgFw0yNjAxMDEw
    MDAwMDBaGA8yMTI2MDEwMTAwMDAwMFowIDEQMA4GA1UECgwHRXhhbXBsZTEMMAoG
    A1UEAwwDV2ViMCowBQYDK2VwAyEAt5gn1DxhZWqyd9deSkjyxyd8IivHEokZPfT1
    SZv6IeqjQTA/MA4GA1UdDwEB/wQEAwIHgDATBgNVHSUEDDAKBggrBgEFBQcDATAY
    BgNVHREEETAPgg0qLmV4YW1wbGUub3JnMAUGAytlcANBAA5Ra31eIqBq3wjGJpkp
    jiY5UwJWLWTcCqN3Ukwvv+uzQ4tjE4GgNqhxxuaGZp3u3fKqnfCIlZz14SIX4YSq
    8QA=
    -----END CERTIFICATE-----
    """::bytes;
  Roots = """
    -----BEGIN CERTIFICATE-----
    MIIBODCB66ADAgECAhQ+idtAD2fKNLI19H27auvUZhZWLDAFBgMrZXAwKTEQMA4G
    A1UECgwHRXhhbXBsZTEVMBMGA1UEAwwMRXhhbXBsZSBSb290MCAXDTI2MDEwMTAw
    MDAwMFoYDzIxMjYwMTAxMDAwMDAwWjApMRAwDgYDVQQKDAdFeGFtcGxlMRUwEwYD
    VQQDDAxFeGFtcGxlIFJvb3QwKjAFBgMrZXADIQC3UuAxqHNVYiqqWa7W5Y8BGDRe
    MKdqJnKDZNfjW2kGHKMjMCEwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMC
    AgQwBQYDK2VwA0EAcH2AVNgWYn2xD2Z3jZGNq3XIE0bkL5Ilx/ZM22zR0jwr0Z+H
    5xDs6o31XwToGGLbOKg9g1ofbpdWzP8zS6f5BA==
    -----END CERTIFICATE-----
    """::bytes;

PROCEDURE main(): INTEGER;
VAR chain, roots: Certificates.List; options: Certificates.Options; report: Certificates.Report; status, errorAt: INTEGER;
BEGIN
  ASSERT(Certificates.Read(BYTES(Server), chain, errorAt) = Certificates.Ok);
  ASSERT(Certificates.Read(BYTES(Roots), roots, errorAt) = Certificates.Ok);

  (* The short way: one call and one status. *)
  status := Certificates.Verify(chain, roots, "www.example.org", Certificates.Now());
  ASSERT(Console.PrintLine(Certificates.Describe(status)) = IO.Ok);

  (* The long way tells more. This is another host, so it is refused. *)
  Certificates.Defaults(options); options.host := "www.example.com";
  ASSERT(Certificates.VerifyWith(chain, roots, options, report) = Certificates.WrongHost);
  ASSERT(Console.PrintLine(Certificates.Explain(report)) = IO.Ok);
  RETURN status
END main;
END Main.
```

This program is [examples/check](examples/check/src/Main.ob), and it prints:

```text
The operation succeeded.
The certificate for *.example.org is not valid for www.example.com.
```

[examples/files](examples/files/src/Main.ob) is a small tool that checks files:
`check server.pem /etc/ssl/cert.pem www.example.org`.

## Read certificates

```oberon
PROCEDURE LoadFile*(path: STRING; VAR list: List; VAR errorAt: INTEGER): INTEGER;
PROCEDURE Read*(data: BYTES; VAR list: List; VAR errorAt: INTEGER): INTEGER;
PROCEDURE Add*(data: BYTES; VAR list: List; VAR errorAt: INTEGER): INTEGER;
PROCEDURE Count*(list: List): INTEGER;
PROCEDURE Get*(list: List; index: INTEGER; VAR certificate: Certificate): BOOLEAN;
```

- A `List` holds certificates in their order. It is a plain value with nothing to close.
- PEM and DER are told apart by themselves. One file may hold many certificates. In a PEM file, text and blocks of other kinds, such as
  private keys, are skipped.
- `Add` appends, for example the certificates of a handshake one by one.
- One malformed certificate makes the whole read fail. `errorAt` is the offset where it begins, and the list stays as it was.
- A certificate whose key is of an unsupported kind is read and kept, because real files of roots hold some. It does no harm to the
  others, but no path goes through it.

`Get` shows what a certificate says, in a `Certificate` record:

| Field | Meaning |
|---|---|
| `subject`, `issuer` | Names by RFC 4514, the last part first: `CN=www.example.org,O=Example,C=SE`. Hidden characters are written as `\0A` |
| `serial` | Hexadecimal |
| `notBefore`, `notAfter` | Seconds since 1970, both inclusive. `FormatTime` gives `2026-12-26T21:30:00Z` |
| `keyKind`, `keyBits` | `RSA`, `P256`, `P384`, `Ed25519` or `UnknownKey` |
| `publicKey` | The key as `Crypto.Keys` reads it |
| `authority`, `maxPath` | It may issue others, with at most so many authorities between, or -1 for no limit |
| `keyUsage`, `purposes` | Sets of `DigitalSignature`, ... and of `Server`, `Client`, ... |
| `hasKeyUsage`, `hasPurposes` | Without them there is no restriction |
| `names`, `constraints` | How many `GetName` and `GetConstraint` give, from 0 |
| `der` | The certificate itself |

**Looking is not checking.** Anyone can write anything into a certificate. Believe it only after `Verify` said `Ok`.

## Verify certificates

```oberon
PROCEDURE Verify*(chain, roots: List; host: STRING; now: INTEGER): INTEGER;
PROCEDURE VerifyWith*(chain, roots: List; options: Options; VAR report: Report): INTEGER;
PROCEDURE Defaults*(VAR options: Options);
PROCEDURE Explain*(report: Report): STRING;
PROCEDURE Now*(): INTEGER;
```

- The first certificate of `chain` is the one that is checked. The others may help on the way, in any order. They are never trusted.
- Extended key usage must name servers, or clients, in every certificate that has it. "Any purpose" is not enough.
- `now` is in seconds since 1970. `Now()` reads the system's clock.
- `VerifyWith` also checks clients: set `options.purpose := Certificates.Client` and leave `host` empty. After `Ok`, look into the first
  certificate of `report.path` to see who it is.
- For a server, a missing or malformed host is `InvalidHost`. There is no way to skip this check.
- `report` has the `status`, the `path` from the first certificate to the trusted one, and after a failure `errorAt`, the place in `chain`
  of the certificate that is wrong, or -1. After a failure `path` is a list that nobody has touched: as `options.roots` it would mean what the system trusts. `Explain` says it in one sentence for people. It is short and safe to print,
  whatever a certificate says.

**Everything in `roots` is trusted as it is.**

- An intermediate certificate in `roots` ends the path. Nobody asks who issued it.
- A server's own certificate in `roots` is accepted without an issuer, which suits self-signed ones.
- Time still counts: an **expired root gives `Expired`**. Its key usage, purposes, path length and name constraints count as well. Only its
  signature is not checked.
- A root must say that it is an authority. Very old roots of version 1 do not, and are refused.

### Hosts

By RFC 9525. Only the alternative names count, never the common name. An asterisk must be the whole first label, stands for exactly one
label, and needs at least two more behind it: `*.example.org` fits `www.example.org`, but not `example.org` or `a.b.example.org`. An
address fits only an IP name, never a DNS name. An underscore is allowed in a host, so `a_b.example.org` fits `*.example.org`. Give international names in their ASCII form, `xn--bcher-kva.example`.

### Statuses

If several things are wrong, the most serious one is reported, so **`Expired` and `NotYetValid` mean that everything else is right**, and
`WrongHost` that the path is right.

| Status | Meaning | What to do |
|---|---|---|
| `Ok` | Done | |
| `Syntax` | Not a well-formed certificate or PEM file | See `errorAt` |
| `Truncated` | The data ends early | |
| `TooLarge` | Over a limit, see below | |
| `NoCertificate` | There is none | |
| `FileMissing`, `CannotRead` | About the file | |
| `InvalidHost` | The host is missing or malformed, or was given for a client | Give the bare name or address, without port and brackets |
| `Expired`, `NotYetValid` | A certificate of the path, by the time that you gave | Renew it, or look at the clock |
| `WrongHost` | The certificate is for others | |
| `WrongPurpose` | Not for servers, or not for clients | |
| `UnknownExtension` | A critical extension that is not enforced here | |
| `NotAuthority` | Issued by one that must not issue | |
| `PathTooLong` | Over `MaxPath`, or over what an authority allows | |
| `NameNotAllowed` | An authority must not issue for this name | |
| `Unsupported` | Another kind of key or signature | |
| `WeakKey` | RSA below 2048 bits | |
| `InvalidKey` | Malformed or unsafe, such as RSA with the exponent 3 | |
| `WeakAlgorithm` | Signed with MD5 or SHA-1 | |
| `WrongAlgorithm` | The two places that name the signature algorithm differ | |
| `NotAuthentic` | The signature is wrong | |
| `UnknownIssuer` | Nothing leads to a root | Often the server left out an intermediate certificate |
| `TooMuchWork` | Too many ways to try. The search was not finished | Remove certificates of the same name that you no longer need. Look for certificates that are out of date, too |

`Describe(status)` gives a sentence for each. On failure lists stay as they were. Compare a status with the names above: `oberon doc` shows these constants without their numbers.

## Limits of certificates

| Limit | Value |
|---|---|
| `MaxBytes`, one certificate as DER | 65536 |
| `MaxCertificates` in one list | 1024 |
| `MaxNames`, alternative names in one certificate, and as many constraints | 2048 |
| Extensions in one certificate | 256 |
| `MaxPath`, certificates in one path with both ends | 10 |
| `MaxFile`, bytes that `LoadFile` and `TLS.Stream` read | 16777216 |

`MaxFile` is there because a wrong path can lead to a large file, such as the image of a disk, which would be read into the memory whole. A device such as `/dev/zero` is not read and gives
`CannotRead`. A named pipe is waited for, until somebody writes into it and closes it, and no time limit ends that: give the path of a file. The file of macOS has a third of a MiB.
`Read` and `Add` have no such limit.

One `Verify` checks 20 signatures at most, and a fixed amount of other work: reading candidates and comparing names. Real chains need two to four signatures. Issuers that are
out of date are passed over without a signature as long as another way may be right, and one whose key has the name that the certificate gives is tried first. So an authority that was often
renewed costs no signature more than another, with a new key or with the old one. But if more than 20 have the same name, are all in time, and the certificates do not name the
key, the right one may come too late. `TooMuchWork` means that the search was not finished: remove what you no longer need from the chain and from your roots, and look for certificates that are out of date, too. [LIMITS.md](LIMITS.md) gives the reason for each limit.

## What certificates may hold

- Keys: RSA of 2048 to 8192 bits, ECDSA on P-256 and P-384, Ed25519. Every key in the path must be one of them.
- Signatures: RSA PKCS #1 v1.5 and PSS, ECDSA with either curve, each with SHA-256, SHA-384 or SHA-512, and Ed25519. PSS needs one hash for both
  parts and a salt as long as the digest.
- Extensions that are enforced: key usage, extended key usage, basic constraints, alternative names, name constraints for DNS, IP, mail
  and directory names. A constraint on names of another kind refuses every such name.
- **Not supported:** revocation by CRL or OCSP, certificate policies, certificate transparency, and fetching missing certificates.
  `TLS.Certificates` does not look for the roots of the system: load a file of roots. `TLS.Stream` does.
- Making certificates is not supported either. See [TODO.md](TODO.md).

Reading is strict DER with one exception: zeros at the end of key usage are accepted, because two Trustwave roots in use have them.
Two things that RFC 5280 forbids but that do no harm are accepted too: negative serial numbers, which a root in use has, and years before 2050 with
four digits.

## Differences from OpenSSL

The tests compare with `openssl verify -partial_chain -auth_level 2 -purpose sslserver`. On purpose, this library

accepts what OpenSSL refuses:

- a chain in which several certificates have the name of the issuer and only a later one has the right key, or leads to a root.
  OpenSSL follows one way.
- a host with a dot at the end, which is taken off.

refuses what OpenSSL accepts:

- names such as `w*.example.org`, in which the asterisk is only a part of a label;
- a server's or client's certificate whose key usage lacks `DigitalSignature`, which TLS 1.3 needs;
- a root of version 1;
- a subject and an issuer that differ in their spelling, for example in capital letters. Every byte must be the same;
- certificate policies marked critical, and critical name constraints in a certificate that is no authority;
- a name such as `*.example.org` if an authority excludes `secret.example.org`, because the asterisk could stand for it. Where only a
  full Unicode comparison could tell whether a name is excluded, it is;
- unsupported kinds of keys and signatures, PSS with a short salt, Ed25519 with parameters, RSA of 2047 bits and RSA with the exponent 3.

## How it is checked

On macOS arm64 with Oberon 1.2.0, every test in debug and optimized builds, but `tests/traces` only optimized. In the debug build `tests/openssl` had 50 random chains and not 1000.

- `tests` has 137 chains made by hand, right and wrong: expired, wrong host, no authority, too long, constraints broken, forged,
  algorithms exchanged. `tests/openssl` gives each of them to `openssl verify` (4.1.0) as well. The answers agree but for
  the differences above.
- `tests/openssl` also makes 1000 random chains and compares the answers, and reads all 128 roots of macOS and compares names, serials and times
  with `openssl x509`.
- `tests/vectors` has 16 chains with RSA, RSA-PSS, ECDSA and Ed25519 keys that OpenSSL made. `tests/make` made them.
- `tests/reading` has about a hundred malformed certificates, fields and PEM files, and `tests/hostile` every changed byte and every cut of a certificate,
  6000 cases of random damage and noise, authorities that all sign each other, and both sides of every limit.

`TLS.Session`:

- `tests/session` talks to `tests/src/Peer.ob`, a server that was written apart from the client. It has its own messages, records and
  key schedule, and shares only the ciphers and hashes of `@oberon/crypto`. It checks every byte that the
  client sends and does wrong what a test tells it: every message and record at every point, wrong fields, wrong proofs, changed bits, cuts, records of one byte, and both
  sides of every limit.
- `tests/partner` talks to `openssl s_server` 4.1.0 on the same machine: every cipher, every kind of key, retries, padding, ALPN, key updates, a
  secret that both export, and servers that must be refused.
- `tests/stops` gives the session up after every single byte that the server sends before it is ready, some 2700 times in four kinds of handshake.
- `tests/random` puts another source in the place of the random numbers, one that fails.
- `tests/traces` looks for the secrets of a session in memory. What it covers stands under [What is erased](#what-is-erased).

`TLS.Stream`:

- `tests/stream` uses real sockets and the same server of our own: a record of 16 KiB read 100 bytes at a time with a wait before each read, data that comes together with the
  end of the handshake, a server that is slow and a caller that only wants to write, a server that reads nothing, one that drops the connection as soon as it hears that no more comes, cuts, bytes before the protection, old copies,
  time limits, the loop of `examples/page` with a server that never stops, and the files of roots.
- `tests/connect` talks to `openssl s_server`: pages, the same loop with more data than it wants, an upload that is closed in the order above, and a mail server with STARTTLS. `s_server` cannot do STARTTLS itself, so the test speaks
  the lines before the protection and hands the connection over to it.

## Running the tests

```sh
git clone https://github.com/frogfishio/oberon-tls.git
cd oberon-tls
gritpack sync
sh tests/run.sh src
sh tests/run.sh reading
sh tests/run.sh vectors
sh tests/run.sh session
sh tests/run.sh stream
sh tests/run.sh stops
sh tests/run.sh hostile
sh tests/run.sh random
sh tests/run.sh traces
```

Exit status 0 means that every test passed. A failure names the line that failed. `tests/run.sh` builds one test and runs it. These need OpenSSL 4,
and the path of its program:

```sh
sh tests/run.sh openssl /opt/homebrew/opt/openssl/bin/openssl 1000 /etc/ssl/cert.pem
sh tests/run.sh partner /opt/homebrew/opt/openssl/bin/openssl
sh tests/run.sh connect /opt/homebrew/opt/openssl/bin/openssl
```

`stream`, `random` and `traces` put one module of `tests/host` in the place of another: the names of the files that the system trusts, or the source of random numbers in
`@oberon/crypto`. `tests/run.sh` does this in its copy.

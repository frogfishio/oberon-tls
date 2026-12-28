# Limits

What a user meets, with the statuses, is in the README under "Limits of a connection", "How far a time limit can be passed" and "Limits
of certificates". This page gives the reason for each number that stands in the code. When a number is only the choice of this library, the
status or the sentence of `Explain` says so, so that nobody looks for a mistake in a certificate.

## messages-before-data
- Value: 131072
- Why: until the server has proved who it is, it is a stranger, and its messages are kept in memory until they are whole. 128 KiB is room for
  sixteen certificates of 8 KB. Most servers send 3 to 6 KB.
- At the limit: the session fails with `TooLarge`.

## certificates-from-the-server
- Value: 16
- Why: public servers send two to four. Sixteen leaves room for authorities that are signed twice, and for a server that sends more than it
  needs. Each one costs time to read before anybody is trusted.
- At the limit: the session fails with `TooLarge`.

## records-before-data
- Value: 1024
- Why: every record costs the same work, however short it is. Without this limit the 128 KiB could come as 131,072 records of one byte, each with
  its own seal. With 1,024, a server may still cut 128 KiB into records of 128 bytes. The largest is 16,384, and the smallest that a client can ask for in RFC 8449 is 64.
- At the limit: the session fails with `TooMuch`.

## records-without-data
- Value: 256
- Why: empty records, tickets and new keys are allowed, but give the program nothing, and a server that sends only these would keep it busy for
  ever. Servers send one to four tickets, and a new key once in millions of records. Every record with data begins the count again.
- At the limit: the session fails with `TooMuch`.

## a-cookie
- Value: 8192
- Why: a server that asks for a second first message can give a cookie to be sent back. RFC 8446 allows 65,535 bytes. The client's message
  has a fixed room, and 8 KB is far more than the hash and the few fields that servers put there.
- At the limit: the session fails with `TooLarge`.

## names-of-protocols
- Value: 1024
- Why: `options.protocols` is what a program offers, such as `h2,http/1.1`. The longest registered name has less than 30 characters, and the
  list goes into the same fixed room as the cookie.
- At the limit: `Open` gives `InvalidProtocols`, and nothing is sent.

## room-for-the-first-message
- Value: 12288, 17664
- Why: the first is the array in which messages of the client are made: the longest cookie and the longest list of protocols, about 1.4 KB of keys, and
  the rest. The second is all that waits to be sent at one time: one record of the greatest size, 16,384 bytes, with what protects it, and
  the short records that may follow it.
- At the limit: the limits on what goes in make sure that it is never reached. A mistake there would stop the program and not send
  something wrong.

## reads-in-one-call
- Value: 4
- Why: `ReadSome` of a stream may read from the network several times before it has data to give: a record of 16 KiB takes two reads. After four, it says `WouldBlock`, so
  that a program can look at the clock while a server sends one record after the other without data. What is left makes an event at once.
- At the limit: `WouldBlock`, and the next call goes on.

## one-read
- Value: 16384
- Why: the size of the buffer between the network and the session: one record of the greatest size, without its seal. It is also the most that a call
  works on before the program can look at the clock.
- At the limit: the rest is read by the next call.

## bytes-of-a-certificate
- Value: 65536, 87384
- Why: a certificate is read whole before anybody has checked it. Those in use have 1 to 3 KB, and some with hundreds of names 10 to 20 KB. The second number is
  the same as Base64 in a PEM file.
- At the limit: `TooLarge`.

## names-in-a-certificate
- Value: 2048
- Why: each name may have to be compared with each constraint above it. Public authorities allow 100 to 250 names in one certificate.
- At the limit: `TooLarge`.

## extensions-of-a-certificate
- Value: 256
- Why: an extension must not come twice, so each is compared with those before it. Certificates in use have about ten.
- At the limit: `TooLarge`.

## certificates-in-a-list
- Value: 1024
- Why: the places of all their names are kept in an array of this length while a chain is checked. The systems that we know trust 120 to
  160 authorities.
- At the limit: `TooLarge`, and the list stays as it was. The file of the system gives `Session.BadRoots`, which names the reason.

## bytes-of-a-file
- Value: 16777216
- Why: a wrong path can lead to a large file, such as the image of a disk, which would be read into the memory whole. 1,024 certificates in
  PEM need about 2 MB.
- At the limit: `TooLarge`.

## length-of-a-path
- Value: 10
- Why: public chains have three or four certificates, with both ends, and companies seldom more than five. The path is an array of this length.
- At the limit: `PathTooLong`, if no shorter way leads to a trusted certificate.

## signatures-of-a-search
- Value: 20, 4, 2
- Why: a signature is the dearest part of a check, and a server can send authorities of one name in the worst order. The longest path needs nine,
  so this is twice as many and two more. Real chains need two to four, also those with authorities that are signed twice. An issuer whose
  key has the name that the certificate gives is tried first, in the first two of four rounds. One that is out of date is passed over without a signature, and tried only if no other way
  is right, to tell what is wrong. So an authority that was often renewed costs no signature more than another, with a new key or with the old one.
- At the limit: `TooMuchWork`: the search was not finished. Remove certificates of the same name that you no longer need, and look for some that are out of date.

## work-of-a-search
- Value: 100000, 100, 20000
- Why: comparing names and reading candidates costs time as well, and nobody can look at the clock while it happens. A unit is one comparison of two names, and
  reading a candidate counts at least 100. After 20,000 units the program can look at the clock, but one candidate is always compared to its end.
  All of it takes less than 0.1 seconds on an Apple M1. Ten times as much would let a server keep a program for seconds without a single signature. A certificate with 100 names below an authority with 900 constraints fits, or one with 2,048 names below 40 constraints.
- At the limit: `TooMuchWork`: the search was not finished.

## text-for-people
- Value: 120, 3
- Why: a sentence of `Explain` can hold text from a stranger's certificate. It shows 120 characters of a name and three hosts, so that it stays shorter than a screen.
- At the limit: `...` or `and 5 more`.

## pieces-of-work
- Value: 256, 1024, 4096, 32
- Why: arrays in which bytes and characters are collected or copied, and 32 parts of a name that are written backwards at a time. Longer values are done in several steps.
- At the limit: nothing happens but another step.

## what-an-integer-holds
- Value: 4, 132, 281474976710655
- Why: a length in DER may be written in up to 126 bytes. Four of them reach 4 GB, more than any certificate may have, and are announced by the byte 128 + 4 = 132. The last number is where one more step
  could pass the largest INTEGER, in a part of a dotted name.
- At the limit: `Syntax` for the length. In the text of a dotted name a part that is larger is shown as a sign that it is too large.

## files-of-the-system
- Value: 4
- Why: the systems that this library knows keep the certificates that they trust in one of four places. The README lists them.
- At the limit: on another system the reason is `Session.NoRoots`. Load a file into `options.roots`.

## records-with-one-key
- Value: 16777216
- Why: RFC 8446, section 5.5, allows about 24 million full records with one AES-GCM key. After 16 million the client takes a new one.
- At the limit: nothing that a user sees: a KeyUpdate goes out before the next record.

## fixed-by-the-standard
- Value: 2, 3, 4, 5, 7, 10, 11, 12, 16, 21, 24, 31, 32, 48, 60, 63, 64, 65, 127, 128, 249, 253, 255, 256, 8160, 16384, 16640, 1114111, 62167219200,
  253402300799
- Why: RFC 8446 and its ciphers fix the sizes of heads, seals, keys, nonces, digests, random numbers, labels and exported secrets, RFC 5280 and X.690 the
  form of a certificate, RFC 1035 the length of a host and of its labels, the calendar the parts of a time, and ASCII and Unicode the
  borders of characters. A serial number has 20 bytes and
  one for its sign. The two last numbers are the seconds from 1970 back to the year 0 and on to the end of the year 9999.
- At the limit: a message or certificate that breaks them is refused, with `IllegalMessage`, `Syntax` or `InvalidHost`. `Export` gives `InvalidRange`.

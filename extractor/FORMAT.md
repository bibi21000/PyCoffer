# PyCoffer survival coffer format (v1)

This document is the contract between PyCoffer (the Python writer, layer 1)
and the survival extractor (the C reader, layer 3, see `extractor.c`). It
describes everything the extractor must decode, and nothing else. It is
written to be understandable decades from now: no link is required, every
constant is spelled out.

All integers are **unsigned, little-endian**, unless stated otherwise.
"SHA-256", "HMAC", "zstd" and "tar" refer to the well-known public
specifications.

## 1. Overview

A survival coffer (`.coffer` file) is a sequence of encrypted chunks. After
decryption and reassembly, a chunk stream is a zstd frame; decompressed, it
is a tar archive whose members hold one more zstd frame each: the stored
files.

```
disk file = chunk * n
chunk     = META (32 bytes) + payload (META.size bytes)
payload   = SecretBox seal of a plaintext chunk
plaintext = HEADER (26 bytes) + data
```

Layer order on write: `member content -> zstd (per member) -> tar -> zstd
(container) -> Nacl chunk encryption -> disk`. The reader reverses it:
`disk -> chunks -> SecretBox open -> zstd (container) -> tar -> zstd (per
member) -> member content`.

## 2. Chunk framing (META)

Each chunk starts with a 32-byte META header, the packed form of `struct
'<8I'` (8 little-endian uint32, C: `uint32_t meta[8]`):

| word   | content                                                       |
|--------|---------------------------------------------------------------|
| [0]    | `payload_size` : number of payload bytes that follow the META |
| [1]    | `chunk_format_version` : 1 for this format                    |
| [2]    | `cipher_suite_version` : 0 for the Nacl (SecretBox) suite     |
| [3..7] | reserved, must be 0                                           |

A reader must reject `payload_size` greater than its configured maximum
(the writer never emits a plaintext chunk larger than 65504 bytes by
default, and never larger than 33554432 bytes = 32 MiB, half of the format
limit `MAX_CHUNK_SIZE` = 67108864), or a chunk format / cipher suite it
does not know. Fail closed on unknown versions.

## 3. Encryption (Nacl / SecretBox, cipher suite 0)

The payload is the output of NaCl `crypto_secretbox_easy` (libsodium
naming), aka TweetNaCl `crypto_secretbox`, aka PyNaCl
`nacl.secret.SecretBox.encrypt`:

* key: 32 bytes, an XSalsa20-Poly1305 shared secret;
* layout: `nonce (24 bytes) || ciphertext (plain_len + 16 bytes)`;
* the ciphertext starts with a 16-byte Poly1305 MAC (the standard
  `crypto_secretbox` zero-padding convention applies for raw TweetNaCl:
  see section 8);
* the nonce is random per chunk: the same plaintext never produces the
  same bytes. **The container is not byte-reproducible** - verification is
  semantic (see section 7, golden vectors).

A MAC failure means the chunk (or the key) is wrong: abort, never
continue.

## 4. Plaintext chunk header (chunk format version 1)

The decrypted plaintext chunk is `HEADER (26 bytes) + data`:

`HEADER = struct '<B16sQB'` :

| field         | size | content                                             |
|---------------|------|-----------------------------------------------------|
| `version`     | 1    | 1                                                   |
| `stream_id`   | 16   | random bytes, constant for the whole file           |
| `counter`     | 8    | uint64 LE, 0 for the first chunk, +1 per chunk      |
| `flags`       | 1    | bit 0 (`0x01`) = `FLAG_FINAL`, other bits 0         |

Integrity of the stream: a reader must check that every chunk carries the
same `stream_id` as the first chunk, and that counters are consecutive
without gap or repeat. The file is complete only when a chunk with
`FLAG_FINAL` is decoded; if the stream ends before a `FLAG_FINAL` chunk,
the file is truncated (PyCoffer calls this a `TruncatedError`). The final
chunk may carry an empty `data` (header only).

Default plaintext chunk size (writer): 65504 bytes of `HEADER + data`
(65536 buffer - 32 META). Readers must accept any size up to their
configured maximum: do not hardcode 65504.

## 5. Compression (zstd, two layers)

**Container layer**: concatenating the `data` of all chunks of the stream
(in counter order) yields a standard zstd frame (magic `0x28 B5 2F FD`),
which decompresses to the tar archive of section 6.

**Member layer**: the content of EVERY tar member is itself a standalone
zstd frame; the stored file is the decompression of that frame. An empty
file is stored as a tiny valid frame (9 bytes for the empty content) that
decompresses to zero bytes.

Both layers are written by python-zstandard, compression level 12, default
window; a decompressor must simply be a conforming zstd decoder
(decompression only: the extractor never compresses).

## 6. Archive (tar)

The container zstd frame decompresses to a tar archive written by Python
`tarfile` with its default format, PAX (POSIX.1-2001) since Python 3.8:

* members are regular files; parent directories may appear as entries;
* each member MAY be preceded by a pax extended header (typeflag `x`,
  named `././@PaxHeader`); its records are `length keyword=value\n` lines
  (the length covers the whole record including the length digits). The
  extractor must honor the `path` record (it carries the real member name;
  long names exceed the 100-byte tar name field) and MAY ignore the other
  records (mtime, ...);
* GNU long-name entries (typeflag `L`) may also appear in archives written
  by other producers: support them the same way (their content is the
  name of the next member);
* typeflags to accept: `0` and `\0` (regular file), `5` (directory), `x`
  (pax extended header), `L` (GNU long name). Anything else: fail closed;
* the extractor should not rely on member ordering, on uid/gid/uname/gname,
  on mtime, or on permission bits: PyCoffer only guarantees the member
  names and their contents;
* member names may contain `/` directory separators. A survival extractor
  MUST refuse absolute paths and `..` components (path traversal) before
  writing anything to disk.
* tar header checksums (the octal field at offset 148, summed with the
  field itself as spaces) must be verified before trusting a header.

## 7. Golden vectors (`vectors/v1/`)

`vectors/v1/coffer.bin` is a real survival coffer encrypted with a
**public** test key (printed in `vectors/v1/ANSWER.txt`: never use it for
real data). The vectors are the shared truth between the Python writer and
the C extractor: passing the vectors is the extractor's definition of
"decoding the format".

`vectors/v1/ANSWER.txt` lists the expected members, in plain ascii, one
`keyword value` pair per line; lines starting with `#` are comments, blank
lines are ignored:

```
vector-version 1
key <64 hex chars>       the public SecretBox key
coffer coffer.bin        the container file name
member <name>            starts a member block
size <n>                 decompressed member size in bytes
sha256 <64 hex chars>    SHA-256 of the decompressed member content
```

The extractor self-test decodes `coffer.bin` and checks, for each member of
ANSWER.txt, its presence, its size and its SHA-256. Byte comparison of
containers is meaningless (random nonces): only semantic verification
counts. Regenerating a set never changes ANSWER.txt for the same vector
version; if the format changes, a new `v<N>` directory is added, never a
rewrite of an old one.

## 8. Implementing crypto_secretbox with TweetNaCl

TweetNaCl's raw `crypto_secretbox` (the C API) uses the historic NaCl
zero-padding convention, not the libsodium "easy" layout:

* inputs are zero-padded: `c` and `m` buffers start with
  `crypto_secretbox_ZEROBYTES` (32) zero bytes; the message is at
  `m + 32`; the result is at `c + 16`;
* `crypto_secretbox_open` expects the ciphertext prefixed with
  `crypto_secretbox_BOXZEROBYTES` (16) zero bytes.

Mapping from the file layout: plaintext chunk = `HEADER + data` where
`HEADER` is 26 bytes; ciphertext payload = `nonce (24) || ct (plain_len +
16)`. With the raw API: copy `ct` to offset 16 of a zeroed buffer (i.e.
drop the 24-byte nonce, leave `BOXZEROBYTES` zeros before the MAC) and
call `crypto_secretbox_open`; the recovered plaintext starts at offset 32
(`ZEROBYTES`) of the output buffer.

Alternatively, implement XSalsa20-Poly1305 directly: HChaCha20-style
subkey derivation is NOT used here - XSalsa20 derives the subkey with
HSalsa20 from `key || nonce[0..16]`, then encrypts with Salsa20 using
nonce `nonce[16..24]` and zero counter, then authenticates the ciphertext
with Poly1305 keyed by the first 32 bytes of the Salsa20 keystream. In
the raw convention the output buffer `c` starts with 16 zero bytes
(`BOXZEROBYTES`), followed by the 16-byte Poly1305 tag, followed by the
encrypted message: only the encrypted message is authenticated, the zero
padding is layout, never input to the MAC.

## 9. What the extractor refuses

Fail closed, always:

* unknown `chunk_format_version` or `cipher_suite_version`;
* reserved META words not zero;
* `payload_size` above the configured maximum;
* MAC failure, wrong key;
* `stream_id` change or non-consecutive counters;
* end of file without `FLAG_FINAL`;
* tar members with absolute paths or `..` components;
* any unknown trailing data after the `FLAG_FINAL` chunk.

The extractor reads, never writes, never upgrades, never "tries its best"
with unknown data: the survival key's value is its predictability.

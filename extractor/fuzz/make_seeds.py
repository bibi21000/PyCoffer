"""Generate the fuzzing corpus seeds from the golden vector set (D6).

The seeds come from the committed vector set extractor/vectors/v1/:

  corpus/container/  the encrypted coffer itself (chunk framing, SecretBox,
                     zstd container layer) plus a few hand-made broken METAs
  corpus/tar/        the decrypted inner tar layer (PAX headers, typeflags,
                     member names, sizes)
  corpus/pax/        the raw PAX record streams extracted from that tar

Run from the repository root:

    python -m extractor.fuzz.make_seeds
"""
import os
import struct
import sys

import zstandard

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from nacl.secret import SecretBox

from pycoffer.vectors import TEST_KEY, VECTOR_VERSION

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "vectors", f"v{VECTOR_VERSION}")
CORPUS = os.path.join(HERE, "corpus")

META_SIZE = 32
HEADER_SIZE = 26
BLOCK_SIZE = 512


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
    print(f"seed {path} ({len(data)} bytes)")


def decode_layers():
    """Decrypt and decompress the vector coffer down to the tar layer.

    Return (tar_layer, pax_records) where pax_records holds the raw 'x'
    record payloads found in the tar layer."""
    with open(os.path.join(VECTORS, "coffer.bin"), "rb") as f:
        disk = f.read()
    box = SecretBox(TEST_KEY)
    frame = b""
    off = 0
    while off < len(disk):
        meta = struct.unpack_from("<8I", disk, off)
        payload = disk[off + META_SIZE:off + META_SIZE + meta[0]]
        plain = box.decrypt(payload)
        frame += plain[HEADER_SIZE:]
        off += META_SIZE + meta[0]
    tar = zstandard.ZstdDecompressor().decompress(
        frame, max_output_size=1 << 30)
    pax = []
    tar_off = 0
    while tar_off + BLOCK_SIZE <= len(tar):
        header = tar[tar_off:tar_off + BLOCK_SIZE]
        if header == b"\0" * BLOCK_SIZE:
            break
        size_field = header[124:136].split(b"\0")[0].strip()
        size = int(size_field, 8)
        if header[156:157] == b"x":
            pax.append(tar[tar_off + BLOCK_SIZE:
                           tar_off + BLOCK_SIZE + size])
        tar_off += BLOCK_SIZE + ((size + BLOCK_SIZE - 1) // BLOCK_SIZE) * BLOCK_SIZE
    return tar, pax


def hand_made_containers():
    """Broken META headers the mutation alone is unlikely to produce."""
    yield "meta_bad_version", struct.pack("<8I", 40, 2, 0, 0, 0, 0, 0, 0) + b"\0" * 40
    yield "meta_bad_suite", struct.pack("<8I", 40, 1, 9, 0, 0, 0, 0, 0) + b"\0" * 40
    yield "meta_bad_reserved", struct.pack("<8I", 40, 1, 0, 0, 0, 0, 0, 7) + b"\0" * 40
    yield "meta_tiny_payload", struct.pack("<8I", 1, 1, 0, 0, 0, 0, 0, 0) + b"\0" * 1
    yield "meta_huge_payload", struct.pack("<8I", 0xFFFFFFFF, 1, 0, 0, 0, 0, 0, 0) + b"\0" * 16
    yield "empty", b""


def hand_made_pax():
    yield "pax_path_short", b"16 path=abc.txt\n"
    name = "d" * 120 + ".txt"
    d = 1
    for _ in range(4):
        d = len(str(d + len(" path=") + len(name) + len("\n")))
    total = d + len(" path=") + len(name) + len("\n")
    yield "pax_path_long", f"{total} path={name}\n".encode()
    yield "pax_bad_len", b"99 path=abc\n"
    yield "pax_no_eq", b"8 pathabc\n"
    yield "pax_empty", b""


def main():
    tar, pax = decode_layers()
    with open(os.path.join(VECTORS, "coffer.bin"), "rb") as f:
        coffer = f.read()
    write(os.path.join(CORPUS, "container", "seed_coffer.bin"), coffer)
    for name, data in hand_made_containers():
        write(os.path.join(CORPUS, "container", name + ".bin"), data)
    write(os.path.join(CORPUS, "tar", "seed_tar.bin"), tar)
    for i, record in enumerate(pax):
        write(os.path.join(CORPUS, "pax", f"seed_pax_{i}.bin"), record)
    for name, data in hand_made_pax():
        write(os.path.join(CORPUS, "pax", name + ".bin"), data)


if __name__ == "__main__":
    main()

import struct
import sys
import zlib

HEADER_FORMAT = "<4sHHII"  # magic(4s), version(H), record_size(H), dtc(I), count(I)
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)
CRC_SIZE = 4
FRAME_FORMAT = "<QIf"


def parse_forensic_dump(filepath: str) -> None:
    with open(filepath, "rb") as f:
        raw = f.read()

    if len(raw) < HEADER_SIZE + CRC_SIZE:
        raise ValueError("File too small to contain header and CRC32 footer.")

    # 1. Split body (header + payload) from trailing 4-byte CRC32
    body = raw[:-CRC_SIZE]
    (stored_crc,) = struct.unpack("<I", raw[-CRC_SIZE:])
    computed_crc = zlib.crc32(body) & 0xFFFFFFFF

    if stored_crc != computed_crc:
        raise ValueError(
            f"CRC32 MISMATCH! Stored=0x{stored_crc:08X}, Computed=0x{computed_crc:08X}"
        )

    # 2. Unpack and validate header metadata
    magic, version, record_size, dtc_code, frame_count = struct.unpack(
        HEADER_FORMAT, body[:HEADER_SIZE]
    )

    if magic != b"DTCF":
        raise ValueError(f"Invalid magic bytes: {magic!r}")
    if version != 1:
        raise ValueError(f"Unsupported schema version: {version}")
    if record_size != struct.calcsize(FRAME_FORMAT):
        raise ValueError(f"Unexpected record size: {record_size} bytes")

    payload = body[HEADER_SIZE:]
    expected_payload_bytes = frame_count * record_size
    if len(payload) != expected_payload_bytes:
        raise ValueError(
            f"Truncated payload: expected {expected_payload_bytes}B, got {len(payload)}B"
        )

    # 3. Print verified summary and telemetry frames
    print(f"CRC32 Verified : 0x{computed_crc:08X} (OK)")
    print(f"Schema Version : v{version}")
    print(f"Triggered DTC  : 0x{dtc_code:08X}")
    print(f"Frame Count    : {frame_count}\n")

    for idx, (ts, sig_id, val) in enumerate(struct.iter_unpack(FRAME_FORMAT, payload)):
        print(f"Frame {idx}: Time={ts} us | ID=0x{sig_id:X} | Value={val:.2f}")


if __name__ == "__main__":
    try:
        parse_forensic_dump("dtc_freeze_frame_v1.bin")
    except ValueError as err:
        print(f"[CORRUPT DUMP] {err}", file=sys.stderr)
        sys.exit(1)

"""CSRmesh-krypto og SG-beskeder (uden afhængighed af Home Assistant).

Porteret fra nkaminski/csrmesh (LGPL-3.0) og fiskentnt/com.sgsmart.csrmesh.
"""
from __future__ import annotations

import hashlib
import hmac
import struct

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SOURCE = 0x8000
ADDR_BROADCAST = 0x0000
GATT_PART_MAX = 20

OP_LEVEL = 0xFF03
OP_STATUS_GET = 0xFF04
OP_STATUS = 0xFF05
OP_NAME_GET = 0xFF10
OP_NAME = 0xFF11
OP_FAST_STATUS = 0xFF50


def network_key(passphrase: str) -> bytes:
    digest = bytearray(hashlib.sha256(passphrase.encode("utf-8") + b"\x00MCP").digest())
    digest.reverse()
    return bytes(digest[:16])


def _aes_ofb(key: bytes, seq3: bytes, src2: bytes, data: bytes) -> bytes:
    block = seq3 + b"\x00" + src2 + b"\x00" * 10
    ecb = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    stream = b""
    while len(stream) < len(data):
        block = ecb.update(block)
        stream += block
    return bytes(a ^ b for a, b in zip(data, stream))


def _mac(key: bytes, seq3: bytes, src2: bytes, payload: bytes) -> bytes:
    m = bytearray(hmac.new(key, b"\x00" * 8 + seq3 + src2 + payload, hashlib.sha256).digest())
    m.reverse()
    return bytes(m[:8])


def make_packet(key: bytes, seq: int, data: bytes) -> bytes:
    seq3 = (seq & 0xFFFFFF).to_bytes(3, "little")
    src2 = SOURCE.to_bytes(2, "little")
    payload = _aes_ofb(key, seq3, src2, data)
    return seq3 + src2 + payload + _mac(key, seq3, src2, payload) + b"\xff"


def decrypt_packet(key: bytes, frame: bytes) -> tuple[int, int, bytes] | None:
    """(seq, source, plain), eller None hvis rammen ikke passer med nøglen."""
    if len(frame) < 14:
        return None
    if not hmac.compare_digest(_mac(key, frame[0:3], frame[3:5], frame[5:-9]), frame[-9:-1]):
        return None
    plain = _aes_ofb(key, frame[0:3], frame[3:5], frame[5:-9])
    return int.from_bytes(frame[0:3], "little"), int.from_bytes(frame[3:5], "little"), plain


def ext_data(dst: int, opcode: int, data: bytes) -> bytes:
    return struct.pack("<H", dst) + struct.pack(">H", opcode) + data


def level_data(mesh_id: int, location: int, level: int, tid: int, on: bool | None = None,
               inverted: bool = False) -> bytes:
    """FF03: <loc hi lo> <pwr> <niveau 0-100> <tid lo hi> <white>.

    Kommandoen bruger almindelig lysstyrke (1-100), også på LEDDim Smart Push (@MK), selv om
    Push melder status omvendt (se parse_status). inverted findes kun til test.
    """
    level = max(0, min(100, int(level)))
    power = on if on is not None else level > 0
    raw = (100 - level) if (inverted and power and level) else level
    return ext_data(mesh_id, OP_LEVEL, struct.pack(">H", location) + bytes(
        [0x01 if power else 0x00, raw, tid & 0xFF, (tid >> 8) & 0xFF, 0x00]))


def status_get_data(mesh_id: int, location: int) -> bytes:
    return ext_data(mesh_id, OP_STATUS_GET, struct.pack(">H", location))


def name_get_data(location: int = 0, dst: int = ADDR_BROADCAST) -> bytes:
    return ext_data(dst, OP_NAME_GET, struct.pack(">H", location))


def parse_status(src: int, plain: bytes, inverted: bool = False) -> tuple[int, int, bool, int] | None:
    """FF05/FF50 -> (mesh_id, location, tændt, niveau 0-100), ellers None.

    inverted: Push-dæmperne melder 100 - lysstyrke, så 100 betyder slukket og 0 fuld styrke.
    """
    if len(plain) < 8 or plain[2] != 0xFF:
        return None
    op = int.from_bytes(plain[2:4], "big")
    if op not in (OP_STATUS, OP_FAST_STATUS):
        return None
    data = plain[4:]
    location = int.from_bytes(data[0:2], "big")
    if inverted:
        level = 100 - data[3] if data[2] and data[3] <= 100 else 0
        return src, location, level > 0, level
    on = data[2] != 0
    level = data[3] if on and 0 <= data[3] <= 100 else 0
    return src, location, on, level


def parse_name(src: int, plain: bytes) -> tuple[int, int, str] | None:
    """FF11 -> (mesh_id, location, navn som '@MK1A2B'), ellers None."""
    if len(plain) < 12 or plain[2] != 0xFF or int.from_bytes(plain[2:4], "big") != OP_NAME:
        return None
    data = plain[4:]
    chars = data[2:8]
    if not all(0x21 <= c <= 0x7E for c in chars):
        return None
    return src, int.from_bytes(data[0:2], "big"), "@" + chars.decode("latin1").upper()


def parse_devices(text: str) -> dict[int, str]:
    """'Navn = 0x8012' pr. linje -> {mesh_id: navn}."""
    out: dict[int, str] = {}
    for raw in text.replace(";", "\n").replace(",", "\n").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise ValueError(line)
        name, mesh = (p.strip() for p in line.split("=", 1))
        mesh_id = int(mesh, 0)
        if not name or not 0 < mesh_id < 0xFFFF + 1:
            raise ValueError(line)
        out[mesh_id] = name
    if not out:
        raise ValueError("ingen enheder")
    return out

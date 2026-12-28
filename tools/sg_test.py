#!/usr/bin/env python3
"""
sg_test.py - test af SG Smart lysdæmpere (CSRmesh over Bluetooth) fra en Windows-PC.

Kommandoer (se LAES_MIG.md for trin for trin):

  python sg_test.py scan                      find SG-enheder i nærheden
  python sg_test.py listen  --pass 1234       forbind, lyt på meshen og spørg efter navne
  python sg_test.py set MK1A2B on             tænd
  python sg_test.py set MK1A2B off            sluk
  python sg_test.py set MK1A2B 40             dæmp til 40 %
  python sg_test.py status MK1A2B             bed dæmperen om dens status
  python sg_test.py raw 0000ff100000          send rå payload (avanceret)

Protokollen er Qualcomms CSRmesh, som SG bruger. Kryptering og pakkeformat er
porteret fra nkaminski/csrmesh (LGPL-3.0) og SG-kommandoerne fra Homey-appen
fiskentnt/com.sgsmart.csrmesh. Begge kilder skriver selv at LEDDim Smart Push
(@MK) ikke er afprøvet med en rigtig enhed endnu - derfor er dette et testværktøj.
"""

import argparse
import asyncio
import hashlib
import hmac
import json
import os
import struct
import sys
import time
from pathlib import Path

try:
    from bleak import BleakClient, BleakScanner
except ImportError:
    sys.exit("Mangler 'bleak'. Kør:  pip install bleak cryptography")
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
except ImportError:
    sys.exit("Mangler 'cryptography'. Kør:  pip install bleak cryptography")


# --------------------------------------------------------------------------
# Konstanter
# --------------------------------------------------------------------------

SERVICE_FEF1 = "0000fef1-0000-1000-8000-00805f9b34fb"
CHAR_8003 = "c4edc000-9daf-11e3-8003-00025b000b00"
CHAR_8004 = "c4edc000-9daf-11e3-8004-00025b000b00"

SOURCE = 0x8000          # vores egen adresse i meshen (som SG-appen/Homey)
ADDR_BROADCAST = 0x0000
GATT_PART_MAX = 20       # >20 bytes: første 20 til 8003, resten til 8004

OP_LEVEL = 0xFF03        # tænd/sluk/niveau
OP_STATUS_GET = 0xFF04
OP_STATUS = 0xFF05
OP_NAME_GET = 0xFF10
OP_NAME = 0xFF11
OP_FAST_STATUS = 0xFF50
OP_ACK = 0xFF08

OPCODE_NAMES = {
    0xFF03: "FF03 niveau/tænd-sluk",
    0xFF04: "FF04 statusforespørgsel",
    0xFF05: "FF05 status",
    0xFF08: "FF08 kvittering",
    0xFF10: "FF10 navneforespørgsel",
    0xFF11: "FF11 navn",
    0xFF50: "FF50 hurtig status",
    0xFF3C: "FF3C termostat-forespørgsel",
    0xFF3D: "FF3D termostat-temperaturer",
    0xFF3E: "FF3E termostat-setpunkt",
    0xFF42: "FF42 termostat tænd/sluk",
    0xFF5C: "FF5C termostat-indstillinger",
    0xFF5D: "FF5D termostat-forvalg",
}
# Beskeder hvis data starter med hjemmets location id (2 bytes, high byte først)
WITH_LOCATION = {0xFF03, 0xFF04, 0xFF05, 0xFF08, 0xFF10, 0xFF11, 0xFF3C,
                 0xFF3D, 0xFF3E, 0xFF42, 0xFF50, 0xFF5C, 0xFF5D}

PRODUCTS = {
    "MD": "LEDDim Smart (Gen2)", "MK": "LEDDim Smart Push (Gen2)",
    "MU": "TW LEDDim Smart Push (Gen2)", "MW": "TW LEDDim Smart (Gen2)",
    "MC": "LEDDim Smart Pill (Gen2)", "MR": "LEDDim Smart DIN (Gen2)",
    "MB": "LEDDim Smart Master (Gen2)", "MT": "HeatReg Smart (Gen2)",
    "MP": "Smart Plug (Gen2)", "MS": "Smart Switch (Gen2)",
    "SK": "LEDDim Smart Push (Gen3)", "SD": "LEDDim Smart (Gen3)",
    "SW": "TW LEDDim Smart (Gen3)", "ST": "HeatReg Smart (Gen3)",
    "GK": "LEDDim Smart Push (Gen4)", "GD": "LEDDim Smart (Gen4)",
    "GW": "TW LEDDim Smart (Gen4)", "ND": "LEDDim Smart (Gen1)",
}

VERSION = "0.6"
SG_OUI = "00:01:C2"     # MAC-præfiks på SG-dæmperne

CACHE_FILE = Path(__file__).with_name("sg_cache.json")


# --------------------------------------------------------------------------
# CSRmesh-krypto (porteret fra nkaminski/csrmesh crypto.py)
# --------------------------------------------------------------------------

def network_key(passphrase: str) -> bytes:
    """SHA-256 over 'passphrase\\0MCP', byte-vendt, de første 16 bytes = AES-nøgle."""
    digest = bytearray(hashlib.sha256(passphrase.encode("utf-8") + b"\x00MCP").digest())
    digest.reverse()
    return bytes(digest[:16])


def _aes_ofb(key: bytes, seq3: bytes, src2: bytes, data: bytes) -> bytes:
    # IV: | SEQ (3) | 0x00 | source (2) | 0x00 x10 |
    # OFB bygget på AES-ECB (OFB er forældet i nyere 'cryptography').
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
    """| SEQ (3) | source (2) | AES-OFB payload | HMAC (8) | 0xFF |"""
    seq3 = seq.to_bytes(3, "little")
    src2 = SOURCE.to_bytes(2, "little")
    payload = _aes_ofb(key, seq3, src2, data)
    return seq3 + src2 + payload + _mac(key, seq3, src2, payload) + b"\xff"


def verify_packet(key: bytes, frame: bytes) -> bool:
    if len(frame) < 14:
        return False
    return hmac.compare_digest(_mac(key, frame[0:3], frame[3:5], frame[5:-9]), frame[-9:-1])


def decrypt_packet(key: bytes, frame: bytes):
    """Returnerer (seq, source, plain) eller None hvis MAC ikke passer."""
    if not verify_packet(key, frame):
        return None
    plain = _aes_ofb(key, frame[0:3], frame[3:5], frame[5:-9])
    return int.from_bytes(frame[0:3], "little"), int.from_bytes(frame[3:5], "little"), plain


def bruteforce_pin(frames):
    """Prøv alle 4-cifrede PIN-koder (0000-9999) mod opfangede pakker."""
    for frame in frames[:3]:
        for n in range(10000):
            pin = f"{n:04d}"
            if verify_packet(network_key(pin), frame):
                return pin
    return None


# --------------------------------------------------------------------------
# SG-beskeder (fra Homey-appens lib/sgProtocol.js)
# --------------------------------------------------------------------------

def ext_data(dst: int, opcode: int, data: bytes) -> bytes:
    # destination little-endian, opcode high byte først, så data
    return struct.pack("<H", dst) + struct.pack(">H", opcode) + data


def level_data(mesh_id: int, location: int, level: int, tid: int, on=None) -> bytes:
    level = max(0, min(100, int(level)))
    power = on if on is not None else level > 0
    return ext_data(mesh_id, OP_LEVEL, struct.pack(">H", location) + bytes([
        0x01 if power else 0x00, level, tid & 0xFF, (tid >> 8) & 0xFF, 0x00]))


def status_get_data(mesh_id: int, location: int) -> bytes:
    return ext_data(mesh_id, OP_STATUS_GET, struct.pack(">H", location))


def name_get_data(location: int = 0, dst: int = ADDR_BROADCAST) -> bytes:
    return ext_data(dst, OP_NAME_GET, struct.pack(">H", location))


def describe(src: int, plain: bytes) -> dict:
    """Læs en dekrypteret besked. Returnerer et dict med det vi kunne læse."""
    out = {"src": src, "dst": int.from_bytes(plain[0:2], "little") if len(plain) >= 2 else None,
           "hex": plain.hex()}
    if len(plain) >= 13 and plain[2] == 0x73 and plain[3] == 0xF7:
        out.update(kind="73F7 Gen1-status", location=int.from_bytes(plain[4:6], "big"),
                   mesh_id=int.from_bytes(plain[6:8], "big"), level=plain[12])
        return out
    if len(plain) < 4 or plain[2] != 0xFF:
        out["kind"] = f"andet ({plain[2:3].hex()})"
        return out
    op = int.from_bytes(plain[2:4], "big")
    data = plain[4:]
    out["opcode"] = op
    out["kind"] = OPCODE_NAMES.get(op, f"{op:04X}")
    if op in WITH_LOCATION and len(data) >= 2:
        out["location"] = int.from_bytes(data[0:2], "big")
    if op == OP_NAME and len(data) >= 8:
        chars = data[2:8]
        if all(0x21 <= c <= 0x7E for c in chars):
            out["name"] = chars.decode("latin1").upper()
    if op in (OP_STATUS, OP_FAST_STATUS) and len(data) >= 4:
        out["on"] = data[2] != 0
        out["level"] = data[3] if data[2] else 0
    return out


def fmt(d: dict) -> str:
    parts = [f"fra 0x{d['src']:04X}", f"til 0x{d['dst']:04X}" if d.get("dst") is not None else "", d["kind"]]
    if "name" in d:
        parts.append(f"navn=@{d['name']}")
    if "location" in d:
        parts.append(f"location=0x{d['location']:04X}")
    if "mesh_id" in d:
        parts.append(f"mesh_id=0x{d['mesh_id']:04X}")
    if "on" in d:
        parts.append("TÆNDT" if d["on"] else "SLUKKET")
    if "level" in d:
        parts.append(f"niveau={d['level']}%")
    parts.append(f"[{d['hex']}]")
    return "  ".join(p for p in parts if p)


# --------------------------------------------------------------------------
# Cache (husker navn -> mesh id / location og sekvensnummer)
# --------------------------------------------------------------------------

def load_cache() -> dict:
    try:
        return json.loads(CACHE_FILE.read_text(encoding="utf-8"))
    except Exception:
        return {"devices": {}, "locations": [], "seq": 0, "tid": 0}


def save_cache(cache: dict) -> None:
    CACHE_FILE.write_text(json.dumps(cache, indent=2, ensure_ascii=False), encoding="utf-8")


SEQ_OVERRIDE = None


def next_seq(cache: dict) -> int:
    global SEQ_OVERRIDE
    if SEQ_OVERRIDE is not None:
        SEQ_OVERRIDE = (SEQ_OVERRIDE + 1) & 0xFFFFFF
        return SEQ_OVERRIDE
    # Altid stigende: tidsbaseret, men aldrig lavere end sidst.
    seq = max(cache.get("seq", 0) + 1, int(time.time() * 4) & 0xFFFFFF)
    seq &= 0xFFFFFF
    seq = seq or 1
    cache["seq"] = seq
    return seq


def next_tid(cache: dict) -> int:
    cache["tid"] = (cache.get("tid", 0) + 1) & 0xFFFF
    return cache["tid"]


def norm_name(name: str) -> str:
    return name.strip().lstrip("@").upper()


# --------------------------------------------------------------------------
# Bluetooth
# --------------------------------------------------------------------------

def sg_name(name):
    if name:
        i = name.find("@")
        if i >= 0 and len(name) - i >= 7:
            return norm_name(name[i:i + 7])
    return None


async def scan_devices(seconds: float, key=None, verbose=True):
    """Scan efter SG-enheder. Returnerer (liste af (navn, device, rssi), FEF1-rammer)."""
    found = {}
    frames = {}
    everything = {}

    def cb(device, adv):
        everything[device.address] = (adv.local_name or device.name, adv.rssi,
                                      [u.lower() for u in (adv.service_uuids or [])],
                                      {k: bytes(v).hex() for k, v in (adv.service_data or {}).items()},
                                      {k: bytes(v).hex() for k, v in (adv.manufacturer_data or {}).items()})
        name = sg_name(adv.local_name or device.name)
        uuids = [u.lower() for u in (adv.service_uuids or [])]
        if not name and device.address.upper().startswith(SG_OUI):
            # Windows får ofte hverken navn eller service-UUID med; kendes på MAC-præfikset.
            name = "?" + device.address.replace(":", "").upper()[-4:]
        if name or SERVICE_FEF1 in uuids:
            prev = found.get(device.address)
            found[device.address] = (name or (prev[0] if prev else None), device, adv.rssi)
        for uuid, data in (adv.service_data or {}).items():
            if uuid.lower() == SERVICE_FEF1 and 18 <= len(data) <= 38:
                frames[bytes(data[:-1])] = bytes(data)

    scanner = BleakScanner(detection_callback=cb)
    await scanner.start()
    await asyncio.sleep(seconds)
    await scanner.stop()
    scan_devices.everything = everything
    devs = sorted(((n, d, r if r is not None else -999) for n, d, r in found.values()), key=lambda t: -t[2])
    return devs, list(frames.values())


async def pick_bridge(args, cache):
    """Find den enhed vi forbinder til (den stærkeste, eller den valgte)."""
    want = norm_name(args.via) if args.via else None
    print(f"Scanner {args.scan:.0f} sek. efter SG-enheder ...")
    devs, frames = await scan_devices(args.scan)
    named = [d for d in devs if d[0]]
    if not named and not want:
        sys.exit("Fandt ingen SG-enheder (navn @xxxxxx eller MAC 00:01:C2:...). Er Bluetooth tændt, og er SG-appen lukket på telefonen?")
    if want and len(want) == 17 and want.count(":") == 5 and not any(d[1].address.upper() == want for d in named):
        print(f"  {want} sås ikke i scanningen; prøver at forbinde direkte ...")
        return ("?" + want.replace(":", "")[-4:], want, None), frames
    if want:
        for d in named:
            if d[0] in (want, "?" + want[-4:]) or d[1].address.upper() == want:
                return d, frames
        sys.exit(f"Fandt ikke @{want} i scanningen.")
    return named[0], frames


class MeshLink:
    """En GATT-forbindelse til én SG-enhed, som videresender til hele meshen."""

    def __init__(self, device, key, cache, on_frame):
        self.device = device
        self.key = key
        self.cache = cache
        self.on_frame = on_frame
        self.client = None
        self._pending = None
        self._resp = {CHAR_8003: True, CHAR_8004: True}

    async def __aenter__(self):
        self.client = BleakClient(self.device, timeout=20.0)
        await self.client.connect()
        svc = self.client.services
        for uuid in (CHAR_8003, CHAR_8004):
            ch = svc.get_characteristic(uuid)
            if ch is None:
                raise RuntimeError(f"Enheden har ikke karakteristikken {uuid} - er det en CSRmesh-enhed?")
            self._resp[uuid] = "write" in ch.properties
        await self.client.start_notify(CHAR_8004, self._on8004)
        try:
            await self.client.start_notify(CHAR_8003, self._on8003)
        except Exception as err:  # nogle enheder har kun notify på 8004
            print(f"  (kunne ikke lytte på 8003: {err})")
        await asyncio.sleep(0.3)
        return self

    async def __aexit__(self, *exc):
        try:
            await self.client.disconnect()
        except Exception:
            pass

    def _on8003(self, _ch, data):
        self._pending = bytes(data)

    def _on8004(self, _ch, data):
        part = bytes(data)
        frame = (self._pending or b"") + part
        if self._pending and not verify_packet(self.key, frame) and verify_packet(self.key, part):
            frame = part  # en hel kort pakke på 8004; den gemte 8003-del hørte ikke til
        self._pending = None
        self.on_frame(frame, "gatt")

    async def send(self, data: bytes, label=""):
        packet = make_packet(self.key, next_seq(self.cache), data)
        save_cache(self.cache)
        print(f"-> sender {label} payload={data.hex()} pakke={packet.hex()}")
        if len(packet) <= GATT_PART_MAX:
            await self.client.write_gatt_char(CHAR_8004, packet, response=self._resp[CHAR_8004])
        else:
            await self.client.write_gatt_char(CHAR_8003, packet[:GATT_PART_MAX], response=self._resp[CHAR_8003])
            await asyncio.sleep(0.025)
            await self.client.write_gatt_char(CHAR_8004, packet[GATT_PART_MAX:], response=self._resp[CHAR_8004])


class FrameLog:
    """Samler og udskriver alt vi hører fra meshen."""

    def __init__(self, key, cache, quiet_own=True):
        self.key = key
        self.cache = cache
        self.raw = []
        self.ok = 0
        self.bad = 0
        self.seen = set()
        self.quiet_own = quiet_own
        self.events = []

    def __call__(self, frame: bytes, how: str):
        if len(frame) < 14:
            return
        sig = frame[:-1]
        if sig in self.seen:
            return
        self.seen.add(sig)
        self.raw.append(frame)
        res = decrypt_packet(self.key, frame)
        if res is None:
            self.bad += 1
            print(f"   [{how}] pakke der IKKE passer med passphrasen ({len(frame)} bytes)")
            return
        self.ok += 1
        _seq, src, plain = res
        if src == SOURCE and self.quiet_own:
            return
        d = describe(src, plain)
        self.events.append(d)
        print(f"<- [{how}] {fmt(d)}")
        self._learn(d)

    def _learn(self, d):
        loc = d.get("location")
        if loc and loc not in self.cache["locations"]:
            self.cache["locations"].append(loc)
            print(f"   * nyt location id lært: 0x{loc:04X}")
        if d.get("name"):
            entry = {"mesh_id": d["src"], "location": loc}
            if self.cache["devices"].get(d["name"]) != entry:
                self.cache["devices"][d["name"]] = entry
                print(f"   * @{d['name']} = mesh id 0x{d['src']:04X}, location 0x{(loc or 0):04X}")
        if d.get("kind", "").startswith("73F7") and d.get("mesh_id"):
            name = f"ND{d['mesh_id']:04X}"
            self.cache["devices"][name] = {"mesh_id": d["mesh_id"], "location": loc}
        save_cache(self.cache)


async def background_adverts(log: FrameLog, stop: asyncio.Event):
    """Lyt også efter mesh-pakker i reklamer (FEF1 service data), hvis Windows tillader det."""
    def cb(_dev, adv):
        for uuid, data in (adv.service_data or {}).items():
            if uuid.lower() == SERVICE_FEF1 and 18 <= len(data) <= 38:
                log(bytes(data), "adv")
    try:
        scanner = BleakScanner(detection_callback=cb)
        await scanner.start()
    except Exception as err:
        print(f"  (scanning sideløbende med forbindelsen virker ikke her: {err})")
        return
    await stop.wait()
    try:
        await scanner.stop()
    except Exception:
        pass


def report_key_problem(log: FrameLog):
    if log.ok == 0 and log.bad > 0:
        print("\nIngen af de hørte pakker passer med passphrasen. Prøver alle 4-cifrede PIN-koder ...")
        pin = bruteforce_pin(log.raw)
        if pin:
            print(f"  FUNDET: netværkets passphrase er {pin}.  Brug  --pass {pin}")
        else:
            print("  Ingen 4-cifret PIN passer. 'Network Isolation' er sandsynligvis slået til i SG-appen,\n"
                  "  og passphrasen er en lang hemmelig kode. Se LAES_MIG.md (afsnittet om Network Isolation).")


# --------------------------------------------------------------------------
# Kommandoer
# --------------------------------------------------------------------------

async def cmd_scan(args):
    key = network_key(args.passphrase)
    print(f"Scanner {args.seconds:.0f} sek. ...")
    devs, frames = await scan_devices(args.seconds)
    everything = getattr(scan_devices, "everything", {})
    print(f"Bluetooth så {len(everything)} enhed(er) i alt.")
    if args.all or not devs:
        for addr, (n, r, uu, sd, md) in sorted(everything.items(), key=lambda kv: -(kv[1][1] or -999)):
            extra = []
            if uu:
                extra.append("uuids=" + ",".join(u[4:8] if u.endswith("-0000-1000-8000-00805f9b34fb") else u for u in uu))
            if sd:
                extra.append("servicedata=" + ",".join(f"{k[4:8]}:{v}" for k, v in sd.items()))
            if md:
                extra.append("maker=" + ",".join(f"{k:04x}:{v}" for k, v in md.items()))
            print(f"  {addr}  RSSI {r if r is not None else '?':>4}  {n or '(intet navn)'}  {'  '.join(extra)}")
    if not devs:
        print("Ingen SG-/CSRmesh-enheder fundet.")
    for name, dev, rssi in devs:
        if name and name.startswith("?"):
            prod = "SG-enhed (Windows så ikke navnet; kendt på MAC)"
        else:
            prod = PRODUCTS.get(name[:2], "ukendt SG-produkt") if name else "CSRmesh (uden navn)"
        print(f"  @{name or '??????':7}  {dev.address}  RSSI {rssi:>4}  {prod}")
    print(f"\n{len(devs)} enhed(er). Den øverste har det stærkeste signal.")
    if frames:
        ok = sum(1 for f in frames if verify_packet(key, f))
        print(f"Hørte {len(frames)} mesh-pakker i reklamerne; {ok} passer med passphrase '{args.passphrase}'.")
        if ok == 0:
            pin = bruteforce_pin(frames)
            print(f"  -> passphrasen ser ud til at være {pin}" if pin else
                  "  -> ingen 4-cifret PIN passer (Network Isolation?)")


async def cmd_listen(args):
    cache = load_cache()
    key = network_key(args.passphrase)
    (name, dev, rssi), adv_frames = await pick_bridge(args, cache)
    log = FrameLog(key, cache)
    for f in adv_frames:
        log(f, "adv")
    print(f"Forbinder til @{name} ({getattr(dev, "address", dev)}, RSSI {rssi}) ...")
    stop = asyncio.Event()
    async with MeshLink(dev, key, cache, log) as link:
        print("Forbundet. Lytter. TRYK GERNE PÅ EN DÆMPER på væggen nu, så den sender sin status.\n")
        bg = asyncio.create_task(background_adverts(log, stop)) if args.adverts else None
        end = time.monotonic() + args.seconds
        asked = set()
        while time.monotonic() < end:
            # Navneforespørgsel: først med location 0000, siden med hvert lært location id.
            for loc in [0] + list(cache["locations"]):
                if loc not in asked:
                    asked.add(loc)
                    await link.send(name_get_data(loc), f"FF10 navneforespørgsel (location 0x{loc:04X})")
                    await asyncio.sleep(1.0)
            await asyncio.sleep(0.5)
        stop.set()
        if bg:
            await bg
    save_cache(cache)
    print(f"\nFærdig. {log.ok} pakker passede med passphrasen, {log.bad} gjorde ikke.")
    report_key_problem(log)
    if cache["locations"]:
        print("Location id(s): " + ", ".join(f"0x{l:04X}" for l in cache["locations"]))
    if cache["devices"]:
        print("Kendte enheder (gemt i sg_cache.json):")
        for n, e in sorted(cache["devices"].items()):
            print(f"  @{n}: mesh id 0x{e['mesh_id']:04X}, location 0x{(e.get('location') or 0):04X}")
    else:
        print("Ingen enheder svarede med navn endnu. Se LAES_MIG.md, 'Hvis listen ikke finder noget'.")


def resolve_target(args, cache):
    """Find mesh id og location id for målet."""
    mesh_id = int(args.mesh_id, 0) if args.mesh_id else None
    location = int(args.location, 0) if args.location else None
    if args.target:
        entry = cache["devices"].get(norm_name(args.target))
        if entry:
            mesh_id = mesh_id if mesh_id is not None else entry["mesh_id"]
            location = location if location is not None else entry.get("location")
    if location is None and len(cache["locations"]) == 1:
        location = cache["locations"][0]
    if mesh_id is None:
        sys.exit(f"Kender ikke mesh id for @{norm_name(args.target or '')}. Kør først 'listen', eller angiv --mesh-id.")
    if location is None:
        sys.exit("Kender ikke hjemmets location id. Kør først 'listen' (og tryk på en dæmper), eller angiv --location.")
    return mesh_id, location


async def run_commands(args, builder, label):
    cache = load_cache()
    key = network_key(args.passphrase)
    mesh_id, location = resolve_target(args, cache)
    (name, dev, rssi), _ = await pick_bridge(args, cache)
    log = FrameLog(key, cache)
    print(f"Forbinder til @{name} ({getattr(dev, "address", dev)}, RSSI {rssi}) ...")
    async with MeshLink(dev, key, cache, log) as link:
        for i in range(args.repeat):
            await link.send(builder(mesh_id, location, cache), f"{label} til 0x{mesh_id:04X} (location 0x{location:04X})")
            await asyncio.sleep(0.4)
        await link.send(status_get_data(mesh_id, location), "FF04 statusforespørgsel")
        await asyncio.sleep(args.wait)
    save_cache(cache)
    answers = [e for e in log.events if e["src"] == mesh_id]
    if answers:
        print(f"\nDæmperen svarede ({len(answers)} besked(er)).")
    else:
        print("\nIntet svar fra dæmperen (det er ikke sikkert den har ignoreret kommandoen - kig på lyset).")
    report_key_problem(log)


async def cmd_set(args):
    v = args.value.lower()
    if v in ("on", "tænd", "taend"):
        builder = lambda m, l, c: level_data(m, l, 0, next_tid(c), on=True)
        label = "TÆND"
    elif v in ("off", "sluk"):
        builder = lambda m, l, c: level_data(m, l, 0, next_tid(c), on=False)
        label = "SLUK"
    else:
        lvl = int(v.rstrip("%"))
        builder = lambda m, l, c: level_data(m, l, lvl, next_tid(c))
        label = f"NIVEAU {lvl}%"
    await run_commands(args, builder, label)


async def cmd_status(args):
    args.repeat = 1
    await run_commands(args, lambda m, l, c: status_get_data(m, l), "FF04 statusforespørgsel")


async def cmd_raw(args):
    cache = load_cache()
    key = network_key(args.passphrase)
    data = bytes.fromhex(args.payload)
    (name, dev, rssi), _ = await pick_bridge(args, cache)
    log = FrameLog(key, cache)
    print(f"Forbinder til @{name} ({getattr(dev, "address", dev)}, RSSI {rssi}) ...")
    async with MeshLink(dev, key, cache, log) as link:
        await link.send(data, "RÅ")
        await asyncio.sleep(args.wait)
    report_key_problem(log)


def main():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--pass", dest="passphrase", default="1234", help="netværkets passphrase (standard 1234)")
    common.add_argument("--via", help="forbind gennem denne enhed (fx MK1A2B) i stedet for den stærkeste")
    common.add_argument("--seq", help="start-sekvensnummer i hex, fx 0xF00000 (test)")
    common.add_argument("--scan", type=float, default=15.0, help="sekunder at scanne før forbindelse (standard 15)")
    p = argparse.ArgumentParser(description="Test af SG Smart CSRmesh-lysdæmpere over Bluetooth.")
    sub = p.add_subparsers(dest="cmd", required=True)
    _add = sub.add_parser
    sub.add_parser = lambda *a, **k: _add(*a, parents=[common], **k)

    s = sub.add_parser("scan", help="find SG-enheder")
    s.add_argument("--seconds", type=float, default=10.0)
    s.add_argument("--all", action="store_true", help="vis alle Bluetooth-enheder, ikke kun SG")

    s = sub.add_parser("listen", help="forbind, lyt og spørg efter navne")
    s.add_argument("--seconds", type=float, default=45.0)
    s.add_argument("--no-adverts", dest="adverts", action="store_false",
                   help="lyt ikke på reklamer samtidig (hvis Windows brokker sig)")

    for cmd, hlp in (("set", "tænd/sluk/dæmp"), ("status", "bed om status")):
        s = sub.add_parser(cmd, help=hlp)
        s.add_argument("target", help="enhedens navn, fx MK1A2B")
        if cmd == "set":
            s.add_argument("value", help="on, off eller 0-100")
            s.add_argument("--repeat", type=int, default=2, help="send kommandoen så mange gange (standard 2)")
        s.add_argument("--mesh-id", help="mesh id, fx 0x8012 (hvis ikke lært af listen)")
        s.add_argument("--location", help="location id, fx 0x1A2B (hvis ikke lært af listen)")
        s.add_argument("--wait", type=float, default=4.0, help="sekunder at lytte efter svar")

    s = sub.add_parser("raw", help="send rå payload i hex: dst(2, LE) + opcode + data")
    s.add_argument("payload")
    s.add_argument("--wait", type=float, default=5.0)

    args = p.parse_args()
    print(f"sg_test.py version {VERSION}")
    if getattr(args, "seq", None):
        global SEQ_OVERRIDE
        SEQ_OVERRIDE = int(args.seq, 0) - 1
    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except Exception:
            pass
    fn = {"scan": cmd_scan, "listen": cmd_listen, "set": cmd_set, "status": cmd_status, "raw": cmd_raw}[args.cmd]
    try:
        asyncio.run(fn(args))
    except KeyboardInterrupt:
        print("\nAfbrudt.")


if __name__ == "__main__":
    main()

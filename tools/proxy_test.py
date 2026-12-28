#!/usr/bin/env python3
"""
proxy_test.py - test SG-dæmperne direkte gennem ESPHome Bluetooth-proxyen (Atom Lite) fra en PC.

Samme pakker som sg_test.py, men sendt via proxyen i stedet for PC'ens egen Bluetooth.
Prøver flere måder at skrive på i én kørsel og viser, hvad dæmperne svarer.

  pip install aioesphomeapi bleak cryptography
  python proxy_test.py --host 192.168.1.50 --via 00:01:C2:12:34:56 --mesh-id 0x8012 --location 0x1A2B

Kræver at sg_test.py ligger i samme mappe (genbruger kryptoen derfra).
Slå SG-integrationen i HA fra, mens testen kører.
"""
import argparse
import asyncio
import sys
import time

try:
    from aioesphomeapi import APIClient
    from aioesphomeapi.model import BluetoothProxyFeature
except ImportError:
    sys.exit("Mangler 'aioesphomeapi'. Kør:  pip install aioesphomeapi bleak cryptography")

import sg_test as sg

CCCD = "00002902-0000-1000-8000-00805f9b34fb"
PROP_WRITE_NR, PROP_WRITE, PROP_NOTIFY = 0x04, 0x08, 0x10


def short(uuid: str) -> str:
    return uuid[4:8] if uuid.endswith("-0000-1000-8000-00805f9b34fb") else uuid


async def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--host", required=True, help="Atom Lite's IP-adresse")
    p.add_argument("--key", default=None, help="API-krypteringsnøgle (kun hvis proxyen har en)")
    p.add_argument("--via", required=True, help="MAC på den dæmper der forbindes til")
    p.add_argument("--mesh-id", required=True)
    p.add_argument("--location", required=True)
    p.add_argument("--pass", dest="passphrase", default="1234")
    args = p.parse_args()

    key = sg.network_key(args.passphrase)
    mesh_id = int(args.mesh_id, 0)
    location = int(args.location, 0)
    mac = args.via.upper()
    addr = int(mac.replace(":", ""), 16)
    cache = sg.load_cache()

    cli = APIClient(args.host, 6053, None, noise_psk=args.key)
    print(f"Forbinder til proxyen {args.host} ...")
    await cli.connect(login=True)
    info = await cli.device_info()
    flags = info.bluetooth_proxy_feature_flags_compat(cli.api_version)
    names = [f.name for f in BluetoothProxyFeature if flags & f.value]
    print(f"Proxy: {info.name}, ESPHome {info.esphome_version}, API {cli.api_version}, funktioner: {names}")

    # Adressetype fra proxyens egne reklamer (0 = public, 1 = random)
    addr_type = {"v": None}

    def on_raw(resp):
        for adv in resp.advertisements:
            if adv.address == addr:
                addr_type["v"] = adv.address_type

    # Abonnementet skal holdes åbent hele testen: proxyen sender kun svar på
    # forbindelser til den klient, der abonnerer på reklamer.
    unsub = cli.subscribe_bluetooth_le_raw_advertisements(on_raw)
    await asyncio.sleep(4)
    print(f"Adressetype for {mac}: {addr_type['v']}")

    log = sg.FrameLog(key, cache)
    got = {"n": 0}
    pending = {"8003": None}
    connected = asyncio.Event()

    def on_state(is_connected: bool, mtu: int, error: int) -> None:
        print(f"  forbindelse: tilsluttet={is_connected} mtu={mtu} fejl={error}")
        if is_connected:
            connected.set()

    print(f"Forbinder til dæmperen {mac} gennem proxyen ...")
    t0 = time.monotonic()
    cancel = await cli.bluetooth_device_connect(
        addr, on_state, timeout=20, feature_flags=flags, has_cache=False,
        address_type=addr_type["v"] if addr_type["v"] is not None else 0)
    await asyncio.wait_for(connected.wait(), 20)
    print(f"  tilsluttet efter {time.monotonic() - t0:.1f} s")

    services = await cli.bluetooth_gatt_get_services(addr)
    chars = {}
    for svc in services.services:
        for ch in svc.characteristics:
            descs = {d.uuid.lower(): d.handle for d in ch.descriptors}
            print(f"  {short(svc.uuid)}  {short(ch.uuid)}  handle {ch.handle}  props 0x{ch.properties:02x}  "
                  f"cccd {descs.get(CCCD)}")
            if ch.uuid.lower() in (sg.CHAR_8003, sg.CHAR_8004, sg.CHAR_8003.replace("8003", "8005"),
                                   sg.CHAR_8003.replace("8003", "8006")):
                chars[ch.uuid.lower()[19:23]] = (ch.handle, descs.get(CCCD))
    h3, c3 = chars["8003"]
    h4, c4 = chars["8004"]

    for name in ("8005", "8006"):
        if name in chars:
            try:
                val = await cli.bluetooth_gatt_read(addr, chars[name][0])
                print(f"  læst {name}: {bytes(val).hex()}")
            except Exception as err:  # noqa: BLE001
                print(f"  kunne ikke læse {name}: {err}")

    def on3(_h, data):
        pending["8003"] = bytes(data)

    def on4(_h, data):
        got["n"] += 1
        part = bytes(data)
        frame = (pending["8003"] or b"") + part
        if pending["8003"] and not sg.verify_packet(key, frame) and sg.verify_packet(key, part):
            frame = part
        pending["8003"] = None
        log(frame, "proxy-notify")

    await cli.bluetooth_gatt_start_notify(addr, h4, on4)
    await cli.bluetooth_gatt_start_notify(addr, h3, on3)
    if flags & BluetoothProxyFeature.REMOTE_CACHING.value:
        for c in (c4, c3):
            if c:
                await cli.bluetooth_gatt_write_descriptor(addr, c, b"\x01\x00")
        print("  CCCD skrevet (0100) på 8003/8004")
    else:
        print("  proxyen skriver selv CCCD")

    print("\nLytter 4 sek. uden at sende (kommer der notifikationer af sig selv?) ...")
    await asyncio.sleep(4)
    print(f"  notifikationer indtil nu: {got['n']}")

    async def send(data: bytes, response: bool, gap: float) -> None:
        packet = sg.make_packet(key, sg.next_seq(cache), data)
        if len(packet) <= 20:
            await cli.bluetooth_gatt_write(addr, h4, packet, response)
        else:
            await cli.bluetooth_gatt_write(addr, h3, packet[:20], response)
            await asyncio.sleep(gap)
            await cli.bluetooth_gatt_write(addr, h4, packet[20:], response)

    variants = [
        ("A: med svar, 25 ms mellem delene", True, 0.025, False),
        ("B: uden svar, 25 ms", False, 0.025, True),
        ("C: med svar, 300 ms", True, 0.3, False),
        ("D: uden svar, 300 ms", False, 0.3, True),
    ]
    results = []
    for label, resp, gap, on in variants:
        before_n, before_ev = got["n"], len(log.events)
        print(f"\n{label}: sender navneforespørgsel, {'TÆND' if on else 'SLUK'} og statusforespørgsel ...")
        try:
            await send(sg.name_get_data(location), resp, gap)
            await asyncio.sleep(0.3)
            for _ in range(2):
                await send(sg.level_data(mesh_id, location, 0, sg.next_tid(cache), on=on), resp, gap)
                await asyncio.sleep(0.3)
            await send(sg.status_get_data(mesh_id, location), resp, gap)
            err = None
        except Exception as e:  # noqa: BLE001
            err = str(e)
            print(f"  FEJL: {err}")
        await asyncio.sleep(3)
        answers = [e for e in log.events[before_ev:] if e["src"] == mesh_id]
        results.append((label, got["n"] - before_n, len(answers), err))
        sg.save_cache(cache)

    print("\n===== RESULTAT =====")
    for label, n, a, err in results:
        print(f"{label}:  notifikationer={n}  svar fra dæmperen={a}  {'FEJL ' + err if err else ''}")
    print("Skriv også hvilke trin (A, B, C, D) lyset faktisk skiftede ved.")

    try:
        await cli.bluetooth_device_disconnect(addr)
    except Exception:  # noqa: BLE001
        pass
    cancel()
    unsub()
    await cli.disconnect()
    print("Husk: genindlæs ESPHome-integrationen for proxyen i HA (eller genstart HA) bagefter.")


if __name__ == "__main__":
    asyncio.run(main())

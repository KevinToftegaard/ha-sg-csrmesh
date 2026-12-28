"""Forbindelsen til SG's CSRmesh gennem Home Assistants Bluetooth (også ESPHome-proxyer)."""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable

from bleak.exc import BleakError
from bleak_retry_connector import BleakClientWithServiceCache, establish_connection

from homeassistant.components import bluetooth
from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.helpers.storage import Store

from . import csrmesh
from .const import CHAR_8003, CHAR_8004, DOMAIN, SERVICE_FEF1, SG_OUI

_LOGGER = logging.getLogger(__name__)

# En mesh-node lægger typisk GATT-forbindelsen på ca. 10 s efter tilslutning.
MAX_LINK_AGE = 24 * 3600.0
# Hold forbindelsen lidt efter sidste kommando, så flere kommandoer kan dele den
# og statussvaret kan nå at komme.
LINGER = 600.0
STORE_VERSION = 1


class SGMesh:
    """Ejer nøglen, sekvensnummeret og den ene GATT-forbindelse til meshen."""

    def __init__(self, hass: HomeAssistant, entry_id: str, passphrase: str, location: int,
                 devices: dict[int, str], bridge: str | None) -> None:
        self.hass = hass
        self.key = csrmesh.network_key(passphrase)
        self.location = location
        self.devices = devices
        self.bridge = bridge.upper() if bridge else None
        self._store: Store = Store(hass, STORE_VERSION, f"{DOMAIN}.{entry_id}")
        self._seq = 0
        self._tid = 0
        self._listeners: dict[int, list[Callable[[bool, int], None]]] = {}
        self.states: dict[int, tuple[bool, int]] = {}
        self.last_seen: dict[int, float] = {}
        self.names: dict[int, str] = {}
        self._lock = asyncio.Lock()
        self._client: BleakClientWithServiceCache | None = None
        self._connected_at = 0.0
        self._idle_task: asyncio.TimerHandle | None = None
        self._pending8003: bytes | None = None
        self._seen: dict[bytes, float] = {}
        self._unsub: CALLBACK_TYPE | None = None
        self._bad_frames = 0
        # Broer der ikke fik en kommando igennem til et bestemt mesh id: {mesh_id: {MAC, ...}}
        self._bad_bridges: dict[int, set[str]] = {}
        self._status_events: dict[int, asyncio.Event] = {}
        self._resp = {CHAR_8003: True, CHAR_8004: True}
        self._chars: dict = {}
        self._no_resp = False
        self._rx_event = asyncio.Event()
        self._last_status: dict[int, tuple[float, int]] = {}

    # ----------------------------------------------------------------- start/stop

    async def async_start(self) -> None:
        data = await self._store.async_load() or {}
        self._seq = int(data.get("seq", 0))
        # tid gemmes også, så den aldrig starter forfra (en dæmper kan afvise en gammel tid).
        self._tid = int(data.get("tid", int(time.time()) & 0xFFFF))
        self.names.update({int(k): v for k, v in data.get("names", {}).items()})
        self._unsub = bluetooth.async_register_callback(
            self.hass,
            self._on_advertisement,
            bluetooth.BluetoothCallbackMatcher(service_data_uuid=SERVICE_FEF1, connectable=False),
            bluetooth.BluetoothScanningMode.PASSIVE,
        )
        # Spørg alle om status lidt efter start (uden at forsinke opstarten).
        self.hass.async_create_background_task(self._initial_poll(), f"{DOMAIN}_initial_poll")

    async def async_stop(self) -> None:
        if self._unsub:
            self._unsub()
            self._unsub = None
        await self._disconnect()
        await self._save()

    async def _initial_poll(self) -> None:
        # Proxyen skal først have set dæmperne, så prøv et par gange.
        for delay in (15, 30, 60, 120, 300):
            await asyncio.sleep(delay)
            try:
                # Navnene fortæller hvilken dæmper (MAC) der har hvilket mesh id.
                await self.async_discover()
                await asyncio.sleep(3)
                await self.async_request_status(list(self.devices))
                return
            except Exception as err:  # noqa: BLE001
                _LOGGER.info("Første kontakt med SG-meshen fejlede (prøver igen): %s", err)

    # ----------------------------------------------------------------- lyttere

    @callback
    def add_listener(self, mesh_id: int, cb: Callable[[bool, int], None]) -> CALLBACK_TYPE:
        self._listeners.setdefault(mesh_id, []).append(cb)

        def remove() -> None:
            self._listeners[mesh_id].remove(cb)

        return remove

    @callback
    def _on_advertisement(self, info: bluetooth.BluetoothServiceInfoBleak,
                          change: bluetooth.BluetoothChange) -> None:
        data = info.service_data.get(SERVICE_FEF1)
        if data and 18 <= len(data) <= 38:
            self._handle_frame(bytes(data), "adv")

    @callback
    def _handle_frame(self, frame: bytes, how: str = "gatt") -> bool:
        now = time.monotonic()
        sig = frame[:-1]
        if sig in self._seen:
            return True
        if len(self._seen) > 500:
            self._seen = {k: t for k, t in self._seen.items() if now - t < 30}
        res = csrmesh.decrypt_packet(self.key, frame)
        if res is None:
            self._bad_frames += 1
            if self._bad_frames in (1, 10, 100):
                _LOGGER.warning("%s mesh-pakke(r) passer ikke med passphrasen (forkert passphrase?)",
                                self._bad_frames)
            return False
        self._seen[sig] = now
        _seq, src, plain = res
        if src == csrmesh.SOURCE:
            return True
        status = csrmesh.parse_status(src, plain)
        _LOGGER.debug("RX (%s) fra 0x%04X: %s", how, src, plain.hex())
        if status and status[1] != self.location:
            _LOGGER.warning("Status fra 0x%04X med location 0x%04X, men integrationen er sat til 0x%04X",
                            src, status[1], self.location)
        if status and status[1] == self.location:
            mesh_id, _loc, on, level = status
            # Push melder 100 både ved sluk og ved fuld styrke. Fuld styrke regnes kun som tændt,
            # når den kommer i forlængelse af en dæmpning op (status ≥ 80 inden for 3 s).
            prev_t, prev_l = self._last_status.get(mesh_id, (0.0, None))
            self._last_status[mesh_id] = (now, level)
            if on and level == 100 and not (prev_l is not None and 80 <= prev_l < 100 and now - prev_t < 3):
                on, level = False, 0
            self.last_seen[mesh_id] = now
            self._set_state(mesh_id, on, level)
            return True
        name = csrmesh.parse_name(src, plain)
        if name:
            mesh_id, loc, text = name
            if self.names.get(mesh_id) != text:
                self.names[mesh_id] = text
                self.hass.async_create_task(self._save())
            self.last_seen[mesh_id] = now
            _LOGGER.info("SG-enhed %s har mesh id 0x%04X, location 0x%04X", text, mesh_id, loc)
            return True
        if src in self.devices:
            self.last_seen[src] = now
        return True

    @callback
    def _set_state(self, mesh_id: int, on: bool, level: int) -> None:
        if (event := self._status_events.get(mesh_id)) is not None:
            event.set()
        prev = self.states.get(mesh_id)
        if on and level == 0 and prev and prev[1]:
            level = prev[1]  # "tændt på sidste niveau"
        self.states[mesh_id] = (on, level)
        for cb in list(self._listeners.get(mesh_id, [])):
            cb(on, level)

    # ----------------------------------------------------------------- afsendelse

    async def async_set_level(self, mesh_id: int, level: int | None, on: bool) -> None:
        """Tænd (evt. på niveau 1-100) eller sluk."""
        # 99 er højeste niveau vi sender: dæmperen melder 100, når den er slukket.
        lvl = 0 if (not on or level is None) else max(1, min(99, level))
        payloads = [csrmesh.level_data(mesh_id, self.location, lvl, self._next_tid(), on=on)] * 2 \
            + [csrmesh.status_get_data(mesh_id, self.location)]
        # Dæmperen svarer med sin status. Kommer der intet svar, prøves en anden bro.
        for attempt in range(3):
            # Andet forsøg skriver uden svar (write-without-response), som en test af GATT-vejen.
            self._no_resp = attempt == 1
            event = self._status_events[mesh_id] = asyncio.Event()
            await self._send(payloads, avoid=mesh_id)
            bridge = self._client.address.upper() if self._client and self._client.address else None
            try:
                await asyncio.wait_for(event.wait(), 2.5)
                _LOGGER.debug("0x%04X svarede via %s", mesh_id, bridge)
                break
            except TimeoutError:
                _LOGGER.debug("Intet svar fra 0x%04X via %s (forsøg %s)", mesh_id, bridge, attempt + 1)
                if bridge:
                    self._bad_bridges.setdefault(mesh_id, set()).add(bridge)
                async with self._lock:
                    await self._disconnect()
        else:
            _LOGGER.warning("0x%04X svarede ikke på kommandoen", mesh_id)
        self._no_resp = False
        if event.is_set():
            return  # dæmperens egen status er allerede vist
        if on:
            self._set_state(mesh_id, True, lvl)
        else:
            prev = self.states.get(mesh_id)
            self.states[mesh_id] = (False, prev[1] if prev else 0)
            for cb in list(self._listeners.get(mesh_id, [])):
                cb(False, self.states[mesh_id][1])

    async def async_request_status(self, mesh_ids: list[int]) -> None:
        await self._send([csrmesh.status_get_data(m, self.location) for m in mesh_ids])

    async def async_discover(self) -> None:
        await self._send([csrmesh.name_get_data(0), csrmesh.name_get_data(self.location)])

    def _next_tid(self) -> int:
        self._tid = (self._tid + 1) & 0xFFFF
        return self._tid

    def _next_seq(self) -> int:
        seq = max(self._seq + 1, int(time.time() * 4) & 0xFFFFFF) & 0xFFFFFF
        self._seq = seq or 1
        return self._seq

    async def _save(self) -> None:
        await self._store.async_save({"seq": self._seq, "tid": self._tid,
                                      "names": {str(k): v for k, v in self.names.items()}})

    async def _send(self, payloads: list[bytes], avoid: int | None = None) -> None:
        async with self._lock:
            for attempt in range(2):
                try:
                    client = await self._ensure_connected(avoid)
                    for data in payloads:
                        packet = csrmesh.make_packet(self.key, self._next_seq(), data)
                        _LOGGER.debug("TX payload=%s pakke=%s", data.hex(), packet.hex())
                        await self._write(client, packet)
                        await asyncio.sleep(0.15)
                    break
                except (BleakError, TimeoutError, OSError) as err:
                    _LOGGER.debug("Sendefejl (forsøg %s): %s", attempt + 1, err)
                    await self._disconnect()
                    if attempt:
                        raise
            self.hass.async_create_task(self._save())
            self._schedule_idle()

    async def _write(self, client: BleakClientWithServiceCache, packet: bytes) -> None:
        if self._no_resp:
            _LOGGER.debug("Skriver uden svar")
            if len(packet) <= csrmesh.GATT_PART_MAX:
                await client.write_gatt_char(self._chars[CHAR_8004], packet, response=False)
            else:
                await client.write_gatt_char(self._chars[CHAR_8003], packet[:csrmesh.GATT_PART_MAX], response=False)
                await asyncio.sleep(0.05)
                await client.write_gatt_char(self._chars[CHAR_8004], packet[csrmesh.GATT_PART_MAX:], response=False)
            return
        if len(packet) <= csrmesh.GATT_PART_MAX:
            await client.write_gatt_char(self._chars[CHAR_8004], packet, response=self._resp[CHAR_8004])
        else:
            await client.write_gatt_char(self._chars[CHAR_8003], packet[:csrmesh.GATT_PART_MAX],
                                         response=self._resp[CHAR_8003])
            await asyncio.sleep(0.025)
            await client.write_gatt_char(self._chars[CHAR_8004], packet[csrmesh.GATT_PART_MAX:],
                                         response=self._resp[CHAR_8004])

    # ----------------------------------------------------------------- forbindelse

    def _suffix_of(self, mesh_id: int | None) -> str | None:
        """De sidste 4 hex-tegn i en dæmpers navn (@MK8185 -> 8185) = de sidste 2 bytes af dens MAC."""
        name = self.names.get(mesh_id) if mesh_id is not None else None
        return name[-4:].upper() if name else None

    @staticmethod
    def _addr_suffix(address: str) -> str:
        return address.replace(":", "").upper()[-4:]

    def _pick_bridge(self, avoid: int | None = None):
        candidates = []
        for info in bluetooth.async_discovered_service_info(self.hass, connectable=True):
            addr = info.address.upper()
            if self.bridge and addr != self.bridge:
                continue
            name = info.name or ""
            if addr.startswith(SG_OUI) or name.startswith("@") or SERVICE_FEF1 in info.service_uuids:
                candidates.append(info)
        if not candidates:
            raise BleakError("Ingen SG-dæmper inden for rækkevidde af en forbindelsesklar Bluetooth-adapter/proxy")
        # En dæmper reagerer måske ikke på en kommando til sig selv, når den kommer ind over
        # GATT-forbindelsen. Forbind derfor gennem en anden, hvis der er en.
        suffix = self._suffix_of(avoid)
        if suffix and not self.bridge:
            others = [i for i in candidates if self._addr_suffix(i.address) != suffix]
            if others:
                candidates = others
        bad = self._bad_bridges.get(avoid, set()) if avoid is not None else set()
        if bad and not self.bridge:
            good = [i for i in candidates if i.address.upper() not in bad]
            if good:
                candidates = good
            else:
                bad.clear()  # alle er prøvet; start forfra
        best = max(candidates, key=lambda i: i.rssi or -999)
        _LOGGER.debug("Skriver med svar: 8003=%s 8004=%s", self._resp[CHAR_8003], self._resp[CHAR_8004])
        _LOGGER.debug("Bro: %s (%s) RSSI %s via %s; kandidater: %s", best.address, best.name, best.rssi,
                      best.source, ", ".join(f"{i.address}/{i.rssi}" for i in candidates))
        return best.device

    async def _ensure_connected(self, avoid: int | None = None) -> BleakClientWithServiceCache:
        suffix = self._suffix_of(avoid)
        bad = self._bad_bridges.get(avoid, set()) if avoid is not None else set()
        addr = (self._client.address or "").upper() if self._client else ""
        del suffix  # en åben forbindelse genbruges; kun en bro der har fejlet for målet skiftes ud
        if (self._client and self._client.is_connected
                and time.monotonic() - self._connected_at < MAX_LINK_AGE
                and addr not in bad):
            return self._client
        await self._disconnect()
        device = self._pick_bridge(avoid)
        _LOGGER.debug("Forbinder til %s", device.address)
        client = await establish_connection(BleakClientWithServiceCache, device, f"SG {device.address}",
                                            max_attempts=3, disconnected_callback=self._on_disconnected)
        self._pending8003 = None
        # Find 8003/8004 inde i CSRmesh-tjenesten FEF1 (samme UUID kan findes i flere tjenester),
        # og brug selve karakteristik-objekterne (handles) i stedet for UUID'er.
        self._chars = {}
        for service in client.services:
            for char in service.characteristics:
                _LOGGER.debug("GATT: tjeneste %s  karakteristik %s  handle %s  %s",
                              service.uuid, char.uuid, char.handle, char.properties)
                if char.uuid.lower() in (CHAR_8003, CHAR_8004) and (
                        service.uuid.lower() == SERVICE_FEF1 or char.uuid.lower() not in self._chars):
                    self._chars[char.uuid.lower()] = char
        for uuid in (CHAR_8003, CHAR_8004):
            char = self._chars.get(uuid)
            if char is None:
                await client.disconnect()
                raise BleakError(f"{device.address} har ikke CSRmesh-karakteristikken {uuid}")
            self._resp[uuid] = "write" in char.properties
            _LOGGER.debug("Bruger %s: handle %s, skriv med svar=%s", uuid[13:18], char.handle, self._resp[uuid])
        try:
            await client.start_notify(self._chars[CHAR_8004], self._on8004)
            await client.start_notify(self._chars[CHAR_8003], self._on8003)
            _LOGGER.debug("Notifikationer slået til på 8003/8004")
        except BleakError as err:
            _LOGGER.warning("Kunne ikke slå notifikationer til: %s", err)
        await asyncio.sleep(0.3)
        self._client = client
        self._connected_at = time.monotonic()
        await self._wait_ready(client)
        return client

    async def _wait_ready(self, client: BleakClientWithServiceCache) -> None:
        """Dæmperen videresender først mesh-trafik nogle sekunder efter forbindelsen (set gennem
        ESPHome-proxy). Send navneforespørgsler, indtil der kommer noget tilbage over forbindelsen."""
        self._rx_event = asyncio.Event()
        start = time.monotonic()
        for _ in range(10):
            packet = csrmesh.make_packet(self.key, self._next_seq(), csrmesh.name_get_data(self.location))
            await self._write(client, packet)
            try:
                await asyncio.wait_for(self._rx_event.wait(), 1.5)
                _LOGGER.debug("Forbindelsen er klar efter %.1f s", time.monotonic() - start)
                return
            except TimeoutError:
                continue
        _LOGGER.warning("Intet svar fra meshen over forbindelsen efter %.0f s", time.monotonic() - start)

    def _on_disconnected(self, client) -> None:
        _LOGGER.debug("Forbindelsen til %s blev afbrudt", getattr(client, "address", "?"))
        if self._client is client:
            self._client = None

    def _on8003(self, _char, data: bytearray) -> None:
        self._pending8003 = bytes(data)

    def _on8004(self, _char, data: bytearray) -> None:
        part = bytes(data)
        _LOGGER.debug("Notifikation 8004: %s (8003 venter: %s)", part.hex(), bool(self._pending8003))
        pending, self._pending8003 = self._pending8003, None
        self.hass.loop.call_soon_threadsafe(self._feed, pending, part)

    @callback
    def _feed(self, pending: bytes | None, part: bytes) -> None:
        if (pending and self._handle_frame(pending + part)) or self._handle_frame(part):
            self._rx_event.set()

    def _schedule_idle(self) -> None:
        if self._idle_task:
            self._idle_task.cancel()
        self._idle_task = self.hass.loop.call_later(
            LINGER, lambda: self.hass.async_create_task(self._idle_disconnect()))

    async def _idle_disconnect(self) -> None:
        if self._lock.locked():
            return
        async with self._lock:
            await self._disconnect()

    async def _disconnect(self) -> None:
        if self._idle_task:
            self._idle_task.cancel()
            self._idle_task = None
        client, self._client = self._client, None
        if client:
            try:
                await client.disconnect()
            except Exception:  # noqa: BLE001
                pass

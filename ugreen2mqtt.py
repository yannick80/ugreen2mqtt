#!/usr/bin/env python3
"""ugreen2mqtt: read a UGREEN NAS locally and publish its values over MQTT.

Runs on the NAS itself. It logs in to the UGOS web API with an administrator
account, reads temperatures, fans and the state of disks, pools and volumes,
and publishes them for Home Assistant (MQTT discovery). It only ever sends
values out: there is no listening port and it subscribes to nothing, so
nothing outside the NAS can reach the account.

Standard library only, so it runs in a plain python image.

The UGOS endpoints and status codes were learned from the Home Assistant
integration by Tom-Bom-badil (github.com/Tom-Bom-badil/home-assistant_ugreen-nas,
GPL-3.0). License of this file: GPL-3.0-or-later.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import logging
import os
import re
import secrets
import socket
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

VERSION = "0.2.0"
LOG = logging.getLogger("ugreen2mqtt")

DISK_STATUS = {
    0: "Nicht erkannt",
    1: "Normal",
    2: "Warnung",
    3: "Kritisch",
    4: "Ausfall",
    5: "Gesperrt",
}
VOLUME_STATUS = {0: "Normal", 1: "Warnung", 2: "Gefährlich", 3: "Fehlerhaft"}
DISK_TYPE = {0: "HDD", 1: "SSD", 2: "M.2", 3: "HDD extern", 4: "SSD extern", 5: "USB"}
POOL_STATUS = {
    0: "Normal",
    1: "Synchronisiert",
    2: "Warnung",
    3: "Degradiert",
    4: "Beschädigt",
    5: "Daten werden organisiert",
    6: "Wird erstellt",
    7: "Wird gelöscht",
    8: "Wird repariert",
    9: "Wird wiederhergestellt",
    10: "Festplatte wird ersetzt",
    11: "Festplatte wird hinzugefügt",
    12: "RAID wird erweitert",
    13: "Upgrade",
    14: "Wartet auf Synchronisierung",
}
# Pool states that are plain activity, not a fault.
POOL_BUSY = {1, 5, 6, 7, 11, 12, 13, 14}


# --- settings -------------------------------------------------------------------------------


def env(name: str, default: Optional[str] = None) -> Optional[str]:
    """An environment variable, or the content of the file named by NAME_FILE."""
    path = os.environ.get(name + "_FILE")
    if path:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    value = os.environ.get(name)
    return value if value not in (None, "") else default


class Settings:
    def __init__(self) -> None:
        self.ugos_url = (env("UGOS_URL", "https://127.0.0.1:9443") or "").rstrip("/")
        self.username = env("UGOS_USERNAME", "") or ""
        self.password = env("UGOS_PASSWORD", "") or ""
        self.mqtt_host = env("MQTT_HOST", "") or ""
        self.mqtt_port = int(env("MQTT_PORT", "1883") or 1883)
        self.mqtt_username = env("MQTT_USERNAME")
        self.mqtt_password = env("MQTT_PASSWORD")
        self.interval = max(10, int(env("INTERVAL", "30") or 30))
        self.base_topic = (env("MQTT_BASE_TOPIC", "ugreen2mqtt") or "ugreen2mqtt").strip("/")
        self.discovery_prefix = (env("MQTT_DISCOVERY_PREFIX", "homeassistant") or "").strip("/")
        self.docker_socket = env("DOCKER_SOCKET", "/var/run/docker.sock") or ""
        self.docker_update_hours = max(1.0, float(env("DOCKER_UPDATE_HOURS", "6") or 6))
        self.docker_ignore = {
            name.strip().lower()
            for name in (env("DOCKER_IGNORE", "") or "").split(",")
            if name.strip()
        }
        self.debug_raw = (env("DEBUG_RAW", "0") or "0").lower() in ("1", "true", "yes")

    def missing(self) -> List[str]:
        need = {
            "UGOS_USERNAME": self.username,
            "UGOS_PASSWORD": self.password,
            "MQTT_HOST": self.mqtt_host,
        }
        return [name for name, value in need.items() if not value]


# --- RSA (the login sends the password encrypted with the NAS's public key) ------------------


def _der_read(data: bytes, pos: int) -> Tuple[int, bytes, int]:
    """Read one DER element at pos: (tag, content, position after it)."""
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    return tag, data[pos : pos + length], pos + length


def parse_rsa_public_key(key: bytes) -> Tuple[int, int]:
    """Modulus and exponent from a PEM or DER key (SubjectPublicKeyInfo or PKCS#1)."""
    if b"-----BEGIN" in key:
        body = b"".join(line for line in key.splitlines() if line and not line.startswith(b"-----"))
        key = base64.b64decode(body)
    tag, outer, _ = _der_read(key, 0)
    if tag != 0x30:
        raise ValueError("not a DER sequence")
    tag, first, pos = _der_read(outer, 0)
    if tag == 0x30:  # SubjectPublicKeyInfo: algorithm, then a bit string holding PKCS#1
        tag, bits, _ = _der_read(outer, pos)
        if tag != 0x03:
            raise ValueError("no bit string in public key")
        _, outer, _ = _der_read(bits[1:], 0)
        tag, first, pos = _der_read(outer, 0)
    if tag != 0x02:
        raise ValueError("no modulus in public key")
    tag, second, _ = _der_read(outer, pos)
    if tag != 0x02:
        raise ValueError("no exponent in public key")
    return int.from_bytes(first, "big"), int.from_bytes(second, "big")


def rsa_encrypt(message: bytes, modulus: int, exponent: int) -> bytes:
    """RSA encryption with PKCS#1 v1.5 padding."""
    size = (modulus.bit_length() + 7) // 8
    if len(message) > size - 11:
        raise ValueError("message too long for this key")
    padding = bytearray()
    while len(padding) < size - len(message) - 3:
        padding.extend(b for b in secrets.token_bytes(size) if b)
    block = b"\x00\x02" + bytes(padding[: size - len(message) - 3]) + b"\x00" + message
    return pow(int.from_bytes(block, "big"), exponent, modulus).to_bytes(size, "big")


# --- UGOS -----------------------------------------------------------------------------------


class UgosError(Exception):
    pass


class Ugos:
    """The few read calls this program needs."""

    def __init__(self, settings: Settings) -> None:
        self.s = settings
        self.token = ""
        # The NAS talks to itself; its certificate is self-signed.
        self._ssl = ssl.create_default_context()
        self._ssl.check_hostname = False
        self._ssl.verify_mode = ssl.CERT_NONE

    def _open(self, request: urllib.request.Request) -> Any:
        return urllib.request.urlopen(request, timeout=15, context=self._ssl)

    def _hide(self, text: str) -> str:
        return text.replace(self.token, "{token}") if self.token else text

    def login(self) -> None:
        body = json.dumps({"username": self.s.username}).encode()
        request = urllib.request.Request(
            self.s.ugos_url + "/ugreen/v1/verify/check?token=",
            data=body,
            headers={"Content-Type": "application/json"},
        )
        with self._open(request) as response:
            rsa_token = response.headers.get("x-rsa-token", "")
        if not rsa_token:
            raise UgosError("Anmeldung: das NAS hat keinen Schlüssel geliefert")
        try:
            key = base64.b64decode(rsa_token)
        except ValueError:
            key = rsa_token.encode()
        modulus, exponent = parse_rsa_public_key(key)
        encrypted = base64.b64encode(rsa_encrypt(self.s.password.encode(), modulus, exponent))
        body = json.dumps(
            {
                "is_simple": True,
                "keepalive": True,
                "otp": True,
                "username": self.s.username,
                "password": encrypted.decode("ascii"),
            }
        ).encode()
        request = urllib.request.Request(
            self.s.ugos_url + "/ugreen/v1/verify/login",
            data=body,
            headers={"Content-Type": "application/json"},
        )
        with self._open(request) as response:
            answer = json.load(response)
        if answer.get("code") != 200:
            raise UgosError(
                "Anmeldung abgelehnt (Code %s): Benutzername oder Passwort prüfen"
                % answer.get("code")
            )
        data = answer.get("data") or {}
        if not data.get("token"):
            if data.get("enable_otp"):
                raise UgosError(
                    "Für dieses Konto ist die Zwei-Faktor-Anmeldung aktiv; "
                    "bitte ein Konto ohne 2FA verwenden"
                )
            raise UgosError("Anmeldung: kein Token in der Antwort")
        self.token = data["token"]
        LOG.info("Am NAS angemeldet")

    def _get_once(self, endpoint: str) -> Dict[str, Any]:
        url = self.s.ugos_url + endpoint
        url += ("&" if "?" in url else "?") + "token=" + self.token
        request = urllib.request.Request(
            url, headers={"Accept-Language": "de-DE", "X-Specify-Language": "de-DE"}
        )
        with self._open(request) as response:
            return json.load(response)

    def get(self, endpoint: str) -> Dict[str, Any]:
        """The data part of a call; {} if the NAS does not offer it."""
        try:
            if not self.token:
                self.login()
            answer = self._get_once(endpoint)
            if answer.get("code") == 1024:  # token expired
                self.login()
                answer = self._get_once(endpoint)
        except urllib.error.HTTPError as err:
            if err.code == 404:
                return {}
            raise UgosError(self._hide("%s: HTTP %s" % (endpoint, err.code))) from None
        except (OSError, ValueError) as err:
            raise UgosError(self._hide("%s: %s" % (endpoint, err))) from None
        if answer.get("code") != 200:
            LOG.debug("%s: Code %s", endpoint, answer.get("code"))
            return {}
        data = answer.get("data")
        return data if isinstance(data, dict) else {"result": data}

    def read_all(self) -> Dict[str, Dict[str, Any]]:
        component = "/ugreen/v1/desktop/components/data?id=desktop.component."
        return {
            "machine": self.get("/ugreen/v1/sysinfo/machine/common"),
            "stat": self.get("/ugreen/v1/taskmgr/stat/get_all"),
            "disks": self.get("/ugreen/v2/storage/disk/list"),
            "pools": self.get("/ugreen/v1/storage/pool/list"),
            "system": self.get(component + "SystemStatus"),
            "temperature": self.get(component + "TemperatureMonitoring"),
        }


# --- from the raw answers to entities -----------------------------------------------------------


def _num(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _int(value: Any) -> Optional[int]:
    number = _num(value)
    return int(number) if number is not None else None


def _first(items: Any, index: int = 0) -> Dict[str, Any]:
    if isinstance(items, list) and len(items) > index and isinstance(items[index], dict):
        return items[index]
    return {}


def _list(value: Any) -> List[Dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []


def slug(text: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(text).lower()).strip("_")


class Entity:
    """One Home Assistant entity and its current value."""

    def __init__(
        self,
        key: str,
        name: str,
        value: Any,
        *,
        kind: str = "sensor",
        device_class: Optional[str] = None,
        unit: Optional[str] = None,
        measurement: bool = False,
        icon: Optional[str] = None,
        diagnostic: bool = False,
    ) -> None:
        self.key = key
        self.name = name
        self.value = value
        self.kind = kind
        self.device_class = device_class
        self.unit = unit
        self.measurement = measurement
        self.icon = icon
        self.diagnostic = diagnostic


def _temperature(key: str, name: str, value: Any) -> Optional[Entity]:
    number = _num(value)
    # The NAS reports 0 for a sensor it cannot read (a sleeping disk, no GPU).
    if number is None or number <= 0:
        return None
    return Entity(key, name, round(number, 1), device_class="temperature", unit="°C", measurement=True)


def _problem(key: str, name: str, on: bool) -> Entity:
    return Entity(key, name, bool(on), kind="binary_sensor", device_class="problem")


def _status(key: str, name: str, code: Any, table: Dict[int, str]) -> Optional[Entity]:
    number = _int(code)
    if number is None:
        return None
    return Entity(key, name, table.get(number, "Unbekannt (%s)" % number), icon="mdi:list-status")


def build_entities(raw: Dict[str, Dict[str, Any]]) -> List[Entity]:
    """Everything worth publishing from one round of answers."""
    out: List[Optional[Entity]] = []
    overview = (raw.get("stat") or {}).get("overview") or {}

    cpu = _first(overview.get("cpu"))
    out.append(_temperature("cpu_temperature", "CPU Temperatur", cpu.get("temp")))
    usage = _num(cpu.get("used_percent"))
    if usage is not None:
        out.append(Entity("cpu_usage", "CPU Auslastung", round(usage, 1), unit="%", measurement=True, icon="mdi:cpu-64-bit"))
    memory = _num(_first(overview.get("mem")).get("used_percent"))
    if memory is not None:
        out.append(Entity("ram_usage", "Arbeitsspeicher Auslastung", round(memory, 1), unit="%", measurement=True, icon="mdi:memory"))

    fans = [("cpu_fan", "CPU-Lüfter", _first(overview.get("cpu_fan")))]
    for index, fan in enumerate(_list(overview.get("device_fan")), start=1):
        fans.append(("fan_%d" % index, "Gehäuselüfter %d" % index, fan))
    for key, name, fan in fans:
        speed = _int(fan.get("speed"))
        if speed is not None:
            out.append(Entity(key + "_speed", name + " Drehzahl", speed, unit="rpm", measurement=True, icon="mdi:fan"))

    system = raw.get("system") or {}
    monitor = raw.get("temperature") or {}
    code = _int(system.get("status"))
    if code is not None:
        out.append(_problem("system_problem", "Systemstatus", code != 0))
        if system.get("message"):
            out.append(Entity("system_message", "Systemmeldung", str(system["message"])[:250], icon="mdi:message-alert-outline"))
    code = _int(monitor.get("status"))
    cpu_code = _int(monitor.get("cpu_status"))
    if code is not None or cpu_code is not None:
        out.append(_problem("temperature_problem", "Temperaturüberwachung", bool(code) or bool(cpu_code)))
        if monitor.get("message"):
            out.append(Entity("temperature_message", "Temperaturmeldung", str(monitor["message"])[:250], icon="mdi:thermometer-alert"))
    code = _int(monitor.get("fan_status"))
    if code is not None:
        out.append(_problem("fan_problem", "Lüfter", code != 0))

    disks = _list((raw.get("disks") or {}).get("result"))
    series = (((raw.get("stat") or {}).get("disk") or {}).get("series")) or []
    for index, disk in enumerate(disks):
        ident = slug(disk.get("name") or disk.get("dev_name") or disk.get("slot") or index + 1)
        name = str(disk.get("label") or disk.get("name") or "Festplatte %d" % (index + 1))
        key = "disk_" + ident
        # The disk list carries the temperature; older systems only have it in the
        # statistics, where series[0] is the total and the disks follow in list order.
        temperature = disk.get("temperature")
        if _num(temperature) is None:
            named = [s for s in _list(series) if s.get("name") and s.get("name") == disk.get("name")]
            temperature = (named[0] if named else _first(series, index + 1)).get("temperature")
        out.append(_temperature(key + "_temperature", name + " Temperatur", temperature))
        kind = _int(disk.get("type"))
        if kind in DISK_TYPE:
            out.append(Entity(key + "_type", name + " Typ", DISK_TYPE[kind], icon="mdi:harddisk", diagnostic=True))
        code = _int(disk.get("status"))
        if code is not None:
            out.append(_status(key + "_status", name + " Zustand", code, DISK_STATUS))
            out.append(_problem(key + "_problem", name, code != 1))
        hours = _int(disk.get("power_on_hours"))
        if hours is not None:
            out.append(Entity(key + "_power_on_hours", name + " Betriebsstunden", hours, unit="h", icon="mdi:timer-outline", diagnostic=True))

    for p_index, pool in enumerate(_list((raw.get("pools") or {}).get("result")), start=1):
        ident = slug(pool.get("name") or "pool%d" % p_index)
        name = str(pool.get("label") or pool.get("name") or "Speicherpool %d" % p_index)
        code = _int(pool.get("status"))
        if code is not None:
            out.append(_status("pool_%s_status" % ident, name + " Zustand", code, POOL_STATUS))
            out.append(_problem("pool_%s_problem" % ident, name, code != 0 and code not in POOL_BUSY))
        if pool.get("level"):
            out.append(Entity("pool_%s_level" % ident, name + " RAID-Typ", str(pool["level"]), icon="mdi:database", diagnostic=True))
        for v_index, volume in enumerate(_list(pool.get("volumes")), start=1):
            v_ident = slug(volume.get("name") or "%s_volume%d" % (ident, v_index))
            v_name = str(volume.get("label") or volume.get("name") or "Volume %d" % v_index)
            code = _int(volume.get("status"))
            health = _int(volume.get("health"))
            if code is not None:
                out.append(_status("volume_%s_status" % v_ident, v_name + " Zustand", code, VOLUME_STATUS))
            if code is not None or health is not None:
                out.append(_problem("volume_%s_problem" % v_ident, v_name, bool(code) or bool(health)))
            total = _num(volume.get("total"))
            used = _num(volume.get("used"))
            if total and used is not None:
                out.append(Entity("volume_%s_usage" % v_ident, v_name + " Belegung", round(used / total * 100, 1), unit="%", measurement=True, icon="mdi:harddisk"))
                out.append(Entity("volume_%s_free" % v_ident, v_name + " frei", round((total - used) / 1e9, 1), device_class="data_size", unit="GB", measurement=True))

    return [e for e in out if e is not None]


def device_info(raw: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    common = (raw.get("machine") or {}).get("common") or {}
    model = str(common.get("model") or "NAS")
    serial = str(common.get("serial") or model)
    # The serial number stays on the NAS: only a short hash of it names the device.
    ident = hashlib.sha256(serial.encode()).hexdigest()[:10]
    info = {
        "identifiers": ["ugreen2mqtt_" + ident],
        "name": "UGREEN " + model if "ugreen" not in model.lower() else model,
        "manufacturer": "UGREEN",
        "model": model,
    }
    if common.get("system_version"):
        info["sw_version"] = str(common["system_version"])
    return info


# --- Docker (optional: container states and image updates) -------------------------------------


class DockerError(Exception):
    pass


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._path)
        self.sock = sock


class Docker:
    """Read-only questions to the Docker daemon over its socket (GET requests only)."""

    def __init__(self, settings: Settings) -> None:
        self.s = settings
        # image reference -> (time of the check, digest in the registry or None)
        self._remote: Dict[str, Tuple[float, Optional[str]]] = {}
        self._local: Dict[str, List[str]] = {}
        self._warned: set = set()
        self._checked: set = set()

    @property
    def enabled(self) -> bool:
        return bool(self.s.docker_socket) and os.path.exists(self.s.docker_socket)

    def get(self, path: str, timeout: float = 20) -> Any:
        connection = _UnixConnection(self.s.docker_socket, timeout)
        try:
            connection.request("GET", path)
            response = connection.getresponse()
            body = response.read()
        except (OSError, http.client.HTTPException) as err:
            raise DockerError("Docker nicht lesbar: %s" % err) from None
        finally:
            connection.close()
        if response.status != 200:
            raise DockerError("Docker: HTTP %s für %s" % (response.status, path.split("?")[0]))
        try:
            return json.loads(body)
        except ValueError:
            raise DockerError("Docker: unlesbare Antwort") from None

    def _local_digests(self, image_id: str) -> List[str]:
        if image_id not in self._local:
            info = self.get("/images/%s/json" % urllib.parse.quote(image_id, safe=":"))
            digests = [str(d).rpartition("@")[2] for d in info.get("RepoDigests") or []]
            self._local[image_id] = [d for d in digests if d.startswith("sha256:")]
        return self._local[image_id]

    def _remote_digest(self, image: str) -> Optional[str]:
        """What the registry has for this tag; asked every few hours only."""
        now = time.monotonic()
        cached = self._remote.get(image)
        if cached and now - cached[0] < self.s.docker_update_hours * 3600:
            return cached[1]
        digest: Optional[str] = cached[1] if cached else None
        try:
            path = "/distribution/%s/json" % urllib.parse.quote(image, safe="/:@")
            found = (self.get(path, timeout=40).get("Descriptor") or {}).get("digest")
            digest = str(found) if found else None
            if digest and image not in self._checked:
                LOG.info("Update-Vergleich für %s funktioniert", image)
                self._checked.add(image)
        except DockerError as err:
            # Say it once per image: without the registry no update can ever show.
            log = LOG.debug if image in self._warned else LOG.warning
            log("Kein Update-Vergleich für %s: %s", image, err)
            self._warned.add(image)
        self._remote[image] = (now, digest)
        return digest

    def containers(self) -> List[Dict[str, Any]]:
        """Name, image, state, health, exit code and digests of every container."""
        out: List[Dict[str, Any]] = []
        for item in self.get("/containers/json?all=1"):
            names = item.get("Names") or []
            name = str(names[0]).lstrip("/") if names else str(item.get("Id", ""))[:12]
            if not name or name.lower() in self.s.docker_ignore:
                continue
            status = str(item.get("Status") or "")
            exit_code = re.search(r"Exited \((\d+)\)", status)
            image = str(item.get("Image") or "")
            entry: Dict[str, Any] = {
                "name": name,
                "image": image,
                "state": str(item.get("State") or "").lower(),
                "unhealthy": "(unhealthy)" in status,
                "exit_code": int(exit_code.group(1)) if exit_code else None,
                "installed": None,
                "latest": None,
            }
            # An image given by its id, or built on the NAS, has no tag to compare.
            if image and not image.startswith("sha256:") and item.get("ImageID"):
                try:
                    local = self._local_digests(str(item["ImageID"]))
                except DockerError:
                    local = []
                if local:
                    remote = self._remote_digest(image)
                    entry["installed"] = local[0]
                    entry["latest"] = remote if remote and remote not in local else local[0]
            out.append(entry)
        # Forget images no container uses any more.
        used = {c["image"] for c in out}
        self._remote = {k: v for k, v in self._remote.items() if k in used}
        return out


CONTAINER_STATE = {
    "running": "Läuft",
    "exited": "Beendet",
    "restarting": "Startet neu",
    "paused": "Pausiert",
    "created": "Angelegt",
    "dead": "Defekt",
    "removing": "Wird entfernt",
}


def container_problem(container: Dict[str, Any]) -> bool:
    """A container that should run and does not, or runs unhealthy."""
    state = container.get("state")
    if container.get("unhealthy") or state in ("restarting", "dead"):
        return True
    # Ended with exit code 0: a job that did its work.
    return state == "exited" and container.get("exit_code") != 0


def build_container_devices(
    containers: List[Dict[str, Any]], nas: Dict[str, Any]
) -> List[Tuple[Dict[str, Any], List[Entity]]]:
    """One Home Assistant device per container, below the NAS."""
    nas_id = nas["identifiers"][0]
    out: List[Tuple[Dict[str, Any], List[Entity]]] = []
    for container in containers:
        ident = slug(container["name"])
        if not ident:
            continue
        key = "container_" + ident
        device = {
            # Not "ugreen2mqtt_<hash>_…": these are no NAS readings.
            "identifiers": [nas_id.replace("ugreen2mqtt_", "u2m_docker_") + "_" + ident],
            "name": container["name"],
            "manufacturer": "Docker",
            "model": "Container",
            "via_device": nas_id,
        }
        state = CONTAINER_STATE.get(container["state"], container["state"] or "Unbekannt")
        if container["unhealthy"]:
            state += " (nicht gesund)"
        entities = [
            _problem(key + "_problem", "Störung", container_problem(container)),
            Entity(key + "_state", "Zustand", state, icon="mdi:docker"),
        ]
        if container["image"]:
            entities.append(
                Entity(key + "_image", "Image", container["image"][:250], icon="mdi:package-variant", diagnostic=True)
            )
        if container["installed"]:
            entities.append(
                Entity(
                    key + "_update",
                    "Image-Update",
                    {
                        "installed_version": container["installed"][:19],
                        "latest_version": (container["latest"] or container["installed"])[:19],
                        "title": container["image"],
                    },
                    kind="update",
                )
            )
        out.append((device, entities))
    return out


# --- MQTT (publish only) ----------------------------------------------------------------------


def _mqtt_str(text: str) -> bytes:
    data = text.encode("utf-8")
    return struct.pack("!H", len(data)) + data


def _mqtt_len(length: int) -> bytes:
    out = bytearray()
    while True:
        byte = length % 128
        length //= 128
        out.append(byte | (0x80 if length else 0))
        if not length:
            return bytes(out)


def mqtt_connect_packet(
    client_id: str,
    keepalive: int,
    username: Optional[str],
    password: Optional[str],
    will_topic: str,
    will_payload: str,
) -> bytes:
    flags = 0x02 | 0x04 | 0x20  # clean session, will, will retained
    payload = _mqtt_str(client_id) + _mqtt_str(will_topic) + _mqtt_str(will_payload)
    if username:
        flags |= 0x80
        payload += _mqtt_str(username)
        if password:
            flags |= 0x40
            payload += _mqtt_str(password)
    header = _mqtt_str("MQTT") + bytes([4, flags]) + struct.pack("!H", keepalive)
    return b"\x10" + _mqtt_len(len(header) + len(payload)) + header + payload


def mqtt_publish_packet(topic: str, payload: str, retain: bool) -> bytes:
    body = _mqtt_str(topic) + payload.encode("utf-8")
    return bytes([0x30 | (1 if retain else 0)]) + _mqtt_len(len(body)) + body


CONNACK_ERRORS = {
    1: "Protokollversion abgelehnt",
    2: "Client-ID abgelehnt",
    3: "Broker nicht verfügbar",
    4: "Benutzername oder Passwort falsch",
    5: "nicht berechtigt (Benutzername und Passwort prüfen)",
}


class MqttError(Exception):
    pass


class Mqtt:
    """A minimal MQTT 3.1.1 client that only publishes (QoS 0)."""

    def __init__(self, settings: Settings, will_topic: str) -> None:
        self.s = settings
        self.will_topic = will_topic
        self.keepalive = max(60, settings.interval * 3)
        self.sock: Optional[socket.socket] = None
        self._last_sent = 0.0

    @property
    def connected(self) -> bool:
        return self.sock is not None

    def connect(self) -> None:
        self.close()
        try:
            sock = socket.create_connection((self.s.mqtt_host, self.s.mqtt_port), timeout=15)
            sock.sendall(
                mqtt_connect_packet(
                    "ugreen2mqtt-" + secrets.token_hex(4),
                    self.keepalive,
                    self.s.mqtt_username,
                    self.s.mqtt_password,
                    self.will_topic,
                    "offline",
                )
            )
            answer = sock.recv(4)
        except OSError as err:
            raise MqttError("MQTT-Broker nicht erreichbar: %s" % err) from None
        if len(answer) < 4 or answer[0] != 0x20:
            sock.close()
            raise MqttError("MQTT-Broker hat die Verbindung nicht bestätigt")
        if answer[3] != 0:
            sock.close()
            raise MqttError("MQTT: " + CONNACK_ERRORS.get(answer[3], "Code %d" % answer[3]))
        sock.settimeout(15)
        self.sock = sock
        self._last_sent = time.monotonic()
        LOG.info("Mit dem MQTT-Broker verbunden")

    def _send(self, packet: bytes) -> None:
        if self.sock is None:
            raise MqttError("keine MQTT-Verbindung")
        try:
            # Drop whatever the broker sent (ping answers); a closed socket shows here.
            self.sock.setblocking(False)
            try:
                if self.sock.recv(4096) == b"":
                    raise OSError("Verbindung vom Broker geschlossen")
            except (BlockingIOError, ssl.SSLWantReadError):
                pass
            finally:
                self.sock.settimeout(15)
            self.sock.sendall(packet)
            self._last_sent = time.monotonic()
        except OSError as err:
            self.close()
            raise MqttError("MQTT-Verbindung verloren: %s" % err) from None

    def publish(self, topic: str, payload: str, retain: bool = True) -> None:
        self._send(mqtt_publish_packet(topic, payload, retain))

    def ping_if_idle(self) -> None:
        if self.sock is not None and time.monotonic() - self._last_sent > self.keepalive / 2:
            self._send(b"\xc0\x00")

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None


# --- Home Assistant discovery -------------------------------------------------------------------


def discovery_config(
    entity: Entity, device: Dict[str, Any], settings: Settings, state_topic: str, availability: str
) -> Tuple[str, Dict[str, Any]]:
    device_id = device["identifiers"][0]
    unique_id = "%s_%s" % (device_id, entity.key)
    config: Dict[str, Any] = {
        "name": entity.name,
        "unique_id": unique_id,
        "state_topic": state_topic,
        "availability_topic": availability,
        "device": device,
        "origin": {"name": "ugreen2mqtt", "sw_version": VERSION},
    }
    if entity.kind == "binary_sensor":
        config["value_template"] = "{{ 'ON' if value_json['%s'] else 'OFF' }}" % entity.key
    elif entity.kind == "update":
        # The value is an object with installed_version, latest_version and title.
        config["value_template"] = "{{ value_json['%s'] | tojson }}" % entity.key
    else:
        config["value_template"] = "{{ value_json['%s'] }}" % entity.key
        # Without fresh values (the program hangs) the sensors become unavailable.
        config["expire_after"] = settings.interval * 6
    if entity.device_class:
        config["device_class"] = entity.device_class
    if entity.unit:
        config["unit_of_measurement"] = entity.unit
    if entity.measurement:
        config["state_class"] = "measurement"
    if entity.icon:
        config["icon"] = entity.icon
    if entity.diagnostic:
        config["entity_category"] = "diagnostic"
    topic = "%s/%s/%s/config" % (settings.discovery_prefix, entity.kind, unique_id)
    return topic, config


def redact(value: Any) -> Any:
    """Raw answers for troubleshooting, without serial numbers and addresses."""
    if isinstance(value, dict):
        return {
            k: ("***" if re.search(r"serial|^sn$|mac|token|uuid|owner|user|(^|_)ip(v[46])?($|_)|host|domain|email", str(k), re.I) else redact(v))
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [redact(v) for v in value[:40]]
    return value


# --- main loop ----------------------------------------------------------------------------------


class Bridge:
    def __init__(self, settings: Settings) -> None:
        self.s = settings
        self.ugos = Ugos(settings)
        self.docker = Docker(settings)
        self.availability = settings.base_topic + "/availability"
        self.state_topic = settings.base_topic + "/state"
        self.mqtt = Mqtt(settings, self.availability)
        self._announced: Dict[str, str] = {}
        self._online: Optional[bool] = None
        self._raw_cleared = False

    def _set_online(self, online: bool) -> None:
        if online != self._online:
            self.mqtt.publish(self.availability, "online" if online else "offline")
            self._online = online

    def cycle(self) -> None:
        if not self.mqtt.connected:
            self.mqtt.connect()
            self._announced = {}
            self._online = None
        try:
            raw = self.ugos.read_all()
        except UgosError as err:
            LOG.warning("NAS nicht lesbar: %s", err)
            self._set_online(False)
            return
        entities = build_entities(raw)
        if not entities:
            LOG.warning("Das NAS hat keine verwertbaren Werte geliefert")
            self._set_online(False)
            return
        device = device_info(raw)
        groups = [(device, entities)]
        docker_read = False
        if self.docker.enabled:
            try:
                groups += build_container_devices(self.docker.containers(), device)
                docker_read = True
            except DockerError as err:
                LOG.warning("%s", err)
        seen = set()
        for group_device, group in groups:
            for entity in group:
                topic, config = discovery_config(
                    entity, group_device, self.s, self.state_topic, self.availability
                )
                seen.add(topic)
                payload = json.dumps(config, ensure_ascii=False, sort_keys=True)
                if self._announced.get(topic) != payload:
                    self.mqtt.publish(topic, payload)
                    self._announced[topic] = payload
        # A container that is gone takes its entities with it.
        gone = [t for t in self._announced if t not in seen and "/u2m_docker_" in t]
        for topic in gone if docker_read else []:
            self.mqtt.publish(topic, "")
            del self._announced[topic]
        entities = [entity for _, group in groups for entity in group]
        state = {entity.key: entity.value for entity in entities}
        self.mqtt.publish(self.state_topic, json.dumps(state, ensure_ascii=False))
        if self.s.debug_raw:
            for name, data in raw.items():
                self.mqtt.publish(
                    "%s/raw/%s" % (self.s.base_topic, name),
                    json.dumps(redact(data), ensure_ascii=False)[:60000],
                )
        elif not self._raw_cleared:
            # Remove raw answers a troubleshooting run left on the broker.
            for name in raw:
                self.mqtt.publish("%s/raw/%s" % (self.s.base_topic, name), "")
            self._raw_cleared = True
        if self._online is not True:
            LOG.info("%d Werte veröffentlicht", len(entities))
        self._set_online(True)

    def run(self) -> None:
        while True:
            started = time.monotonic()
            try:
                self.cycle()
            except MqttError as err:
                LOG.warning("%s", err)
            except Exception:  # noqa: BLE001 - keep running, the next round may work
                LOG.exception("Unerwarteter Fehler")
            wait = self.s.interval - (time.monotonic() - started)
            time.sleep(max(1.0, wait))


def main() -> int:
    logging.basicConfig(
        level=logging.DEBUG if os.environ.get("LOG_LEVEL", "").upper() == "DEBUG" else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stdout,
    )
    settings = Settings()
    missing = settings.missing()
    if missing:
        LOG.error("Es fehlen Einstellungen: %s", ", ".join(missing))
        return 2
    LOG.info("ugreen2mqtt %s: %s -> %s:%s", VERSION, settings.ugos_url, settings.mqtt_host, settings.mqtt_port)
    Bridge(settings).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())

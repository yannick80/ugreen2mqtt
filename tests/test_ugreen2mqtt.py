"""Tests with a stand-in NAS and a stand-in MQTT broker (no network beyond localhost)."""

from __future__ import annotations

import base64
import json
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import ugreen2mqtt as u  # noqa: E402

PASSWORD = "geheim-äöü-123"

STAT = {
    "overview": {
        "cpu": [{"temp": 46, "used_percent": 5.25}],
        "mem": [{"used_percent": 37.1}],
        "cpu_fan": [{"speed": 681, "status": 1}],
        "device_fan": [{"speed": 492, "status": 1}],
    },
    "disk": {"series": [{}, {"temperature": 36}, {"temperature": 0}, {"temperature": 41}]},
}
DISKS = {
    "result": [
        {"name": "sda", "label": "Festplatte 3", "status": 1, "power_on_hours": 1562, "serial": "S1", "type": 0},
        {"name": "sdb", "label": "Festplatte 1", "status": 2, "power_on_hours": 10, "serial": "S2"},
        {"name": "nvme0n1", "label": "M.2-Festplatte 2", "status": 1, "serial": "S3", "type": 2, "temperature": 44},
    ]
}
POOLS = {
    "result": [
        {
            "name": "pool1",
            "label": "Speicherpool 1",
            "level": "raid5",
            "status": 3,
            "volumes": [
                {"name": "volume1", "label": "Volume 1", "status": 0, "health": 0, "total": 8000, "used": 2000}
            ],
        },
        {"name": "pool2", "label": "Speicherpool 2", "level": "basic", "status": 1, "volumes": []},
    ]
}
ANSWERS = {
    "/ugreen/v1/sysinfo/machine/common": {"common": {"model": "DXP4800 Pro", "serial": "SER123", "system_version": "1.9.0"}},
    "/ugreen/v1/taskmgr/stat/get_all": STAT,
    "/ugreen/v2/storage/disk/list": DISKS,
    "/ugreen/v1/storage/pool/list": POOLS,
    "/ugreen/v1/desktop/components/data?id=desktop.component.SystemStatus": {"status": 0, "server_status": 2},
    "/ugreen/v1/desktop/components/data?id=desktop.component.TemperatureMonitoring": {
        "status": 0,
        "cpu_status": 0,
        "fan_status": 1,
        "message": "Lüfter prüfen",
    },
}


def by_key(entities):
    return {e.key: e for e in entities}


def test_entities_from_raw_answers():
    raw = {
        "machine": ANSWERS["/ugreen/v1/sysinfo/machine/common"],
        "stat": STAT,
        "disks": DISKS,
        "pools": POOLS,
        "system": {"status": 0},
        "temperature": {"status": 0, "cpu_status": 0, "fan_status": 1, "message": "Lüfter prüfen"},
    }
    e = by_key(u.build_entities(raw))
    assert e["cpu_temperature"].value == 46
    assert e["cpu_fan_speed"].value == 681 and e["fan_1_speed"].value == 492
    assert e["disk_sda_temperature"].value == 36
    assert "disk_sdb_temperature" not in e  # 0 = sleeping disk, no value
    assert e["disk_nvme0n1_temperature"].value == 44  # the disk list wins over the statistics
    assert e["disk_sda_type"].value == "HDD" and e["disk_nvme0n1_type"].value == "M.2"
    assert e["disk_sda_problem"].value is False and e["disk_sdb_problem"].value is True
    assert e["disk_sdb_status"].value == "Warnung"
    assert e["pool_pool1_status"].value == "Degradiert" and e["pool_pool1_problem"].value is True
    assert e["pool_pool2_problem"].value is False  # syncing is activity, not a fault
    assert e["volume_volume1_usage"].value == 25.0
    assert e["volume_volume1_problem"].value is False
    assert e["system_problem"].value is False
    assert e["fan_problem"].value is True
    assert e["temperature_message"].value == "Lüfter prüfen"
    assert u.build_entities({}) == []


def test_device_keeps_the_serial_private():
    info = u.device_info({"machine": {"common": {"model": "DXP4800 Pro", "serial": "SER123"}}})
    assert "SER123" not in json.dumps(info)
    assert info["name"] == "UGREEN DXP4800 Pro"


def test_redact_hides_identifiers():
    out = u.redact({"serial": "x", "ip": "1.2.3.4", "is_sleep": True, "model": "WD", "list": [{"mac": "aa"}]})
    assert out == {"serial": "***", "ip": "***", "is_sleep": True, "model": "WD", "list": [{"mac": "***"}]}


def test_rsa_matches_a_real_implementation():
    crypto = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    key = crypto.generate_private_key(public_exponent=65537, key_size=2048)
    for encoding, fmt in (
        (serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo),
        (serialization.Encoding.DER, serialization.PublicFormat.PKCS1),
        (serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
    ):
        public = key.public_key().public_bytes(encoding, fmt)
        n, e = u.parse_rsa_public_key(public)
        secret = u.rsa_encrypt(PASSWORD.encode(), n, e)
        assert key.decrypt(secret, padding.PKCS1v15()) == PASSWORD.encode()


def test_mqtt_packets():
    assert u.mqtt_publish_packet("a/b", "hi", True) == b"\x31\x07\x00\x03a/bhi"
    assert u._mqtt_len(321) == b"\xc1\x02"
    packet = u.mqtt_connect_packet("id", 60, "user", "pw", "w", "offline")
    assert packet[0] == 0x10 and packet[2:9] == b"\x00\x04MQTT\x04"
    assert packet[9] == 0x02 | 0x04 | 0x20 | 0x80 | 0x40


# --- end to end ----------------------------------------------------------------------------------


class FakeNas(BaseHTTPRequestHandler):
    key = None
    logins = 0
    expire_once = True

    def log_message(self, *args):
        pass

    def _json(self, data, headers=None):
        body = json.dumps(data).encode()
        self.send_response(200)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import padding

        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path.startswith("/ugreen/v1/verify/check"):
            der = FakeNas.key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            self._json({"code": 200}, {"x-rsa-token": base64.b64encode(der).decode()})
        elif self.path == "/ugreen/v1/verify/login":
            clear = FakeNas.key.decrypt(base64.b64decode(body["password"]), padding.PKCS1v15())
            if clear.decode() == PASSWORD and body["username"] == "admin2":
                FakeNas.logins += 1
                self._json({"code": 200, "data": {"token": "tok%d" % FakeNas.logins}})
            else:
                self._json({"code": 1003, "msg": "wrong"})

    def do_GET(self):
        path, _, token = self.path.rpartition("token=")
        path = path.rstrip("?&")
        if token != "tok%d" % FakeNas.logins:
            self._json({"code": 1024})
        elif FakeNas.expire_once and "pool/list" in path:
            FakeNas.expire_once = False
            FakeNas.logins += 1  # the old token is no longer valid
            self._json({"code": 1024})
        elif path in ANSWERS:
            self._json({"code": 200, "data": ANSWERS[path]})
        else:
            self.send_error(404)


def read_packets(conn, got, stop):
    buf = b""
    conn.settimeout(0.2)
    while not stop.is_set():
        try:
            chunk = conn.recv(65536)
        except socket.timeout:
            continue
        except OSError:
            return
        if not chunk:
            return
        buf += chunk
        while len(buf) >= 2:
            length, shift, pos = 0, 0, 1
            while True:
                if pos >= len(buf):
                    break
                byte = buf[pos]
                length |= (byte & 0x7F) << shift
                shift += 7
                pos += 1
                if not byte & 0x80:
                    break
            if len(buf) < pos + length:
                break
            kind, body = buf[0], buf[pos : pos + length]
            buf = buf[pos + length :]
            if kind == 0x10:
                conn.sendall(b"\x20\x02\x00\x00")
                got.append(("connect", body))
            elif kind & 0xF0 == 0x30:
                n = int.from_bytes(body[:2], "big")
                got.append((body[2 : 2 + n].decode(), body[2 + n :].decode(), bool(kind & 1)))


@pytest.fixture
def stack(monkeypatch):
    crypto = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.rsa")
    FakeNas.key = crypto.generate_private_key(public_exponent=65537, key_size=2048)
    FakeNas.logins = 0
    FakeNas.expire_once = True
    nas = HTTPServer(("127.0.0.1", 0), FakeNas)
    threading.Thread(target=nas.serve_forever, daemon=True).start()
    broker = socket.socket()
    broker.bind(("127.0.0.1", 0))
    broker.listen(1)
    got, stop = [], threading.Event()

    def accept():
        conn, _ = broker.accept()
        read_packets(conn, got, stop)

    threading.Thread(target=accept, daemon=True).start()
    for name, value in {
        "UGOS_URL": "http://127.0.0.1:%d" % nas.server_port,
        "UGOS_USERNAME": "admin2",
        "UGOS_PASSWORD": PASSWORD,
        "MQTT_HOST": "127.0.0.1",
        "MQTT_PORT": str(broker.getsockname()[1]),
        "MQTT_USERNAME": "mq",
        "MQTT_PASSWORD": "mqpw",
        "DOCKER_SOCKET": "",
    }.items():
        monkeypatch.setenv(name, value)
    yield got
    stop.set()
    nas.shutdown()
    broker.close()


def wait_for(got, count):
    import time

    for _ in range(100):
        if len(got) >= count:
            return
        time.sleep(0.05)


def test_end_to_end(stack):
    got = stack
    bridge = u.Bridge(u.Settings())
    bridge.cycle()
    wait_for(got, 40)
    topics = {t: (p, r) for t, p, r in got[1:]}
    state = json.loads(topics["ugreen2mqtt/state"][0])
    assert state["cpu_temperature"] == 46 and state["pool_pool1_problem"] is True
    assert topics["ugreen2mqtt/availability"] == ("online", True)
    assert FakeNas.logins == 3  # first login, expiry, login again
    configs = {t: json.loads(p) for t, (p, _) in topics.items() if t.endswith("/config")}
    assert len(configs) == len(state)
    one = next(c for t, c in configs.items() if t.endswith("_disk_sda_temperature/config"))
    assert one["device_class"] == "temperature" and one["state_topic"] == "ugreen2mqtt/state"
    assert one["device"]["name"] == "UGREEN DXP4800 Pro"
    problem = next(c for t, c in configs.items() if "/binary_sensor/" in t and t.endswith("_fan_problem/config"))
    assert problem["device_class"] == "problem"
    assert PASSWORD not in json.dumps(got[1:]) and "SER123" not in json.dumps(got[1:])
    # A second round sends the state again, but not the unchanged discovery.
    before = len(got)
    bridge.cycle()
    wait_for(got, before + 1)
    assert [t for t, *_ in got[before:]] == ["ugreen2mqtt/state"]
    # The first round without DEBUG_RAW cleared the raw topics.
    assert ("ugreen2mqtt/raw/stat", "", True) in got


def test_wrong_password_reports_offline(stack, monkeypatch):
    got = stack
    monkeypatch.setenv("UGOS_PASSWORD", "falsch")
    bridge = u.Bridge(u.Settings())
    bridge.cycle()
    wait_for(got, 2)
    assert got[1:] == [("ugreen2mqtt/availability", "offline", True)]


# --- Docker ---------------------------------------------------------------------------------------

CONTAINERS = [
    {"Names": ["/grafana"], "Image": "grafana/grafana:latest", "ImageID": "sha256:img1", "State": "running", "Status": "Up 2 hours (healthy)"},
    {"Names": ["/influxdb"], "Image": "influxdb:2", "ImageID": "sha256:img2", "State": "running", "Status": "Up 3 days (unhealthy)"},
    {"Names": ["/backup-job"], "Image": "alpine:3", "ImageID": "sha256:img3", "State": "exited", "Status": "Exited (0) 5 hours ago"},
    {"Names": ["/crashed"], "Image": "sha256:img4", "ImageID": "sha256:img4", "State": "exited", "Status": "Exited (137) 1 hour ago"},
    {"Names": ["/ignored"], "Image": "x:1", "ImageID": "sha256:img5", "State": "exited", "Status": "Exited (1) 1 hour ago"},
]
IMAGES = {
    "sha256:img1": {"RepoDigests": ["grafana/grafana@sha256:" + "a" * 64]},
    "sha256:img2": {"RepoDigests": ["influxdb@sha256:" + "b" * 64]},
    "sha256:img3": {"RepoDigests": []},
}
REGISTRY = {
    "grafana/grafana:latest": "sha256:" + "c" * 64,  # newer than the local image
    "influxdb:2": "sha256:" + "b" * 64,
}


class FakeDocker(BaseHTTPRequestHandler):
    asked = []

    def log_message(self, *args):
        pass

    def do_GET(self):
        FakeDocker.asked.append(self.path)
        data = None
        if self.path == "/containers/json?all=1":
            data = CONTAINERS
        elif self.path.startswith("/images/"):
            data = IMAGES.get(self.path[len("/images/") : -len("/json")])
        elif self.path.startswith("/distribution/"):
            digest = REGISTRY.get(self.path[len("/distribution/") : -len("/json")])
            data = {"Descriptor": {"digest": digest}} if digest else None
        if data is None:
            self.send_error(404)
            return
        body = json.dumps(data).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def docker_socket(tmp_path, monkeypatch):
    import socketserver

    class Server(socketserver.UnixStreamServer):
        def get_request(self):
            request, _ = super().get_request()
            return request, ("docker", 0)

    path = "/tmp/u2m-test-%d.sock" % threading.get_native_id()
    Path(path).unlink(missing_ok=True)
    server = Server(path, FakeDocker)
    FakeDocker.asked = []
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("DOCKER_SOCKET", path)
    monkeypatch.setenv("DOCKER_IGNORE", "Ignored")
    yield path
    server.shutdown()
    server.server_close()
    Path(path).unlink(missing_ok=True)


def test_docker_containers(docker_socket):
    docker = u.Docker(u.Settings())
    assert docker.enabled
    c = {x["name"]: x for x in docker.containers()}
    assert set(c) == {"grafana", "influxdb", "backup-job", "crashed"}
    assert c["grafana"]["installed"] == "sha256:" + "a" * 64
    assert c["grafana"]["latest"] == "sha256:" + "c" * 64
    assert c["influxdb"]["latest"] == c["influxdb"]["installed"]
    assert c["backup-job"]["installed"] is None and c["crashed"]["installed"] is None
    assert [u.container_problem(c[n]) for n in ("grafana", "influxdb", "backup-job", "crashed")] == [
        False,
        True,
        False,
        True,
    ]
    # The registry is asked once per image, not every round.
    docker.containers()
    assert len([p for p in FakeDocker.asked if p.startswith("/distribution/")]) == 2
    assert not [p for p in FakeDocker.asked if not p.startswith(("/containers", "/images", "/distribution"))]


def test_container_devices():
    nas = {"identifiers": ["ugreen2mqtt_0a1b2c3d4e"]}
    containers = [
        {"name": "grafana", "image": "grafana/grafana:latest", "state": "running", "unhealthy": False,
         "exit_code": None, "installed": "sha256:" + "a" * 64, "latest": "sha256:" + "c" * 64},
        {"name": "2fast", "image": "", "state": "restarting", "unhealthy": False,
         "exit_code": None, "installed": None, "latest": None},
    ]
    (dev, ents), (dev2, ents2) = u.build_container_devices(containers, nas)
    assert dev["identifiers"] == ["u2m_docker_0a1b2c3d4e_grafana"] and dev["via_device"] == nas["identifiers"][0]
    e = by_key(ents)
    assert e["container_grafana_problem"].value is False and e["container_grafana_state"].value == "Läuft"
    update = e["container_grafana_update"]
    assert update.kind == "update" and update.value["latest_version"] == "sha256:cccccccccccc"
    assert update.value["installed_version"] == "sha256:aaaaaaaaaaaa"
    assert by_key(ents2)["container_2fast_problem"].value is True
    topic, config = u.discovery_config(update, dev, u.Settings(), "s", "a")
    assert topic == "homeassistant/update/u2m_docker_0a1b2c3d4e_grafana_container_grafana_update/config"
    assert config["value_template"] == "{{ value_json['container_grafana_update'] | tojson }}"
    assert "expire_after" not in config


def test_end_to_end_with_docker(stack, docker_socket):
    got = stack
    bridge = u.Bridge(u.Settings())
    bridge.cycle()
    wait_for(got, 60)
    topics = {t: p for t, p, _ in got[1:]}
    state = json.loads(topics["ugreen2mqtt/state"])
    assert state["container_influxdb_problem"] is True
    assert state["container_grafana_update"]["title"] == "grafana/grafana:latest"
    assert any("/u2m_docker_" in t and t.endswith("container_crashed_problem/config") for t in topics)
    # A removed container takes its entities with it.
    CONTAINERS.pop(3)
    try:
        before = len(got)
        bridge.cycle()
        wait_for(got, before + 3)
        cleared = [t for t, p, _ in got[before:] if p == ""]
        assert cleared and all("container_crashed" in t for t in cleared)
    finally:
        CONTAINERS.insert(3, {"Names": ["/crashed"], "Image": "sha256:img4", "ImageID": "sha256:img4", "State": "exited", "Status": "Exited (137) 1 hour ago"})

"""Grandstream GWN78xx: conexión (banner «Press <Enter>») y lectura con datos demo."""
import socket
import threading

import paramiko
import pytest

from netorch.engine import DemoSession, NetmikoSession, Target, run_collection
from netorch.models import CAT_DOWN, CAT_HOST, CAT_INFRA
from netorch.storage import Storage

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")

PROMPT = b"GWN-DEMO-SW1#"
BANNER = (b"\r\n        Welcome to GRANDSTREAM Layer 2+ Managed Switch\r\n" + b"\r\n" * 12
          + b"  Press <Enter> to continue...")
OUTPUTS = {
    b"show version": b"Loader Version   : 1.0.0.4\r\nFirmware Version : 1.0.17.11",
    b"show info": b"System Name      : GWN-DEMO-SW1\r\nDevice Model     : GWN7803P",
}


class FakeGWN(paramiko.ServerInterface):
    def get_allowed_auths(self, username):
        return "password"

    def check_auth_password(self, username, password):
        return paramiko.AUTH_SUCCESSFUL if password == "gwn" else paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_pty_request(self, *args):
        return True

    def check_channel_shell_request(self, channel):
        threading.Thread(target=self._shell, args=(channel,), daemon=True).start()
        return True

    @staticmethod
    def _shell(chan):
        try:
            chan.send(BANNER)
            buf = b""
            while b"\r" not in buf and b"\n" not in buf:      # espera el Enter del banner
                data = chan.recv(1024)
                if not data:
                    return
                buf += data
            chan.send(b"\r\n" + PROMPT)
            buf = b""
            while True:
                data = chan.recv(1024)
                if not data:
                    break
                buf += data
                while b"\n" in buf or b"\r" in buf:
                    idx = min(i for i in (buf.find(b"\n"), buf.find(b"\r")) if i >= 0)
                    line, buf = buf[:idx].strip(), buf[idx + 1:].lstrip(b"\r\n")
                    if not line:
                        out = b""
                    else:
                        out = OUTPUTS.get(line, b"Unknown command.")
                    chan.send(line + b"\r\n" + (out + b"\r\n" if out else b"") + PROMPT)
        except Exception:
            pass


def _serve():
    key = paramiko.RSAKey.generate(1024)
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)

    def loop():
        while True:
            try:
                client, _ = sock.accept()
            except OSError:
                return
            t = paramiko.Transport(client)
            t.add_server_key(key)
            t.start_server(server=FakeGWN())

    threading.Thread(target=loop, daemon=True).start()
    return sock


def test_connects_past_enter_banner():
    srv = _serve()
    try:
        s = NetmikoSession(Target(host="127.0.0.1", port=srv.getsockname()[1],
                                  platform="grandstream_gwn", username="admin", password="gwn",
                                  timeout=10))
        assert s.hostname() == "GWN-DEMO-SW1"
        assert "GWN7803P" in s.send("show info")
        assert "Unknown command" in s.send("show interfaces status")
        s.close()
    finally:
        srv.close()


@pytest.fixture
def gwn(tmp_path):
    db = Storage(tmp_path / "gwn.db")
    pid = db.create_project("gwn")
    rid = run_collection(db, pid, Target(host="10.20.1.210", platform="grandstream_gwn",
                                         username="u"), [], session_factory=DemoSession)
    run = db.get_run(rid)
    rows = db.get_port_rows(rid)
    ports: dict[str, list] = {}
    for r in rows:
        ports.setdefault(r["port"], []).append(r)
    return run, ports, db


def test_gwn_demo_mapping(gwn):
    run, ports, db = gwn
    assert run["status"] == "ok" and run["hostname"] == "GWN-DEMO-SW1"
    s = run["summary"]
    assert s["puertos_total"] == 28 and s["puertos_activos"] == 14 and s["vlans"] == 8
    assert s["svis"] == 1                                   # VLAN 1 de gestión (show info)
    # APs por LLDP (Bridge, WLAN, Router) con trunk nativa 100
    ap = ports["Eth1/0/1"][0]
    assert ap["device_type"] == "AP" and ap["name"] == "AP-PISO1" and ap["vlan"].startswith("N:100")
    # Uplink al core: switch por LLDP, IP por ARP, todas las MACs del uplink absorbidas
    up = ports["Eth1/0/25"][0]
    assert up["category"] == CAT_INFRA and up["device_type"] == "Switch"
    assert up["name"] == "SW-CORE" and up["ip"] == "10.20.1.72" and up["mac_count"] > 20
    # Equipo final que habla LLDP sin nombre ni capacidades: host, no infraestructura
    lldp_host = ports["Eth1/0/3"][0]
    assert lldp_host["category"] == CAT_HOST and lldp_host["method"] == "LLDP"
    # Host normal (una MAC, sin LLDP) en puerto de acceso VLAN 20 (+VLAN 1 tagged de fábrica)
    host = ports["Eth1/0/5"][0]
    assert host["category"] == CAT_HOST and host["vlan"] == "20 (U) +T:1"
    assert ports["Eth1/0/9"][0]["category"] == CAT_DOWN
    assert not any(p.startswith(("Lag", "lag")) for p in ports)   # LAGs vacíos no se listan


def test_gwn_vendor_from_ieee():
    from netorch.oui import lookup
    assert lookup("ec:74:d7:00:00:01").brand == "Grandstream"


def test_gwn_platform_detection_and_labels():
    from netorch.commands import PLATFORMS, platform_from_text
    assert platform_from_text("GWN7803P") == "grandstream_gwn"
    assert platform_from_text("Grandstream GWN7816P") == "grandstream_gwn"
    assert "GWN78" in PLATFORMS["grandstream_gwn"].label

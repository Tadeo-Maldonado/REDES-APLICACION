"""Parsers para Grandstream GWN78xx (GWN780x / GWN781x / GWN783x).

Formatos tomados de un GWN7803P real (firmware 1.0.17.11):
- `show lldp neighbor`: tabla con columnas separadas por «|».
- `show mac address-table dynamic`: tabla «VID | MAC Address | Type | Ports».
- `show vlan`: bloques «VID / VLAN Name / Untagged Ports / Tagged Ports» con rangos
  (`eth1/0/25-1/0/28`, `lag1-8`, `---`).
- `show interfaces brief`: «Interface PHY Protocol ...» (PHY: up / down / shutdown).
- `show lag`: «Group ID | Type | Ports».
- `show info`: «Mgmt Intf : VLAN 1» + «IP Address : x.x.x.x».
"""
from __future__ import annotations

import re

from ..models import Interface, MacEntry, Neighbor, ParsedData, Vlan
from ..utils import IPV4, MAC_ANY, normalize_mac
from .common import Guard, clean_mac_entries, generic_arp, normalize_caps, tagging_mode


def expand_ports(text: str) -> list[str]:
    """'eth1/0/1-1/0/2,eth1/0/25,lag1-8,---' -> ['eth1/0/1', 'eth1/0/2', 'eth1/0/25', 'lag1'..]."""
    out: list[str] = []
    for tok in re.split(r"[,\s]+", (text or "").strip()):
        if not tok or set(tok) <= {"-"}:
            continue
        m = re.match(r"^(?:eth)?(\d+/\d+/)(\d+)-(?:eth)?(?:\d+/\d+/)?(\d+)$", tok, re.I)
        if m:
            out += [f"eth{m.group(1)}{i}" for i in range(int(m.group(2)), int(m.group(3)) + 1)]
            continue
        m = re.match(r"^lag(\d+)-(?:lag)?(\d+)$", tok, re.I)
        if m:
            out += [f"lag{i}" for i in range(int(m.group(1)), int(m.group(2)) + 1)]
            continue
        m = re.match(r"^(?:eth)?(\d+/\d+/\d+)$", tok, re.I)
        if m:
            out.append(f"eth{m.group(1)}")
        elif re.match(r"^lag\d+$", tok, re.I):
            out.append(tok.lower())
    return out


def _cells(line: str) -> list[str]:
    return [c.strip() for c in line.split("|")]


def parse_lldp(text: str) -> list[Neighbor]:
    neighbors = []
    for line in (text or "").splitlines():
        if "|" not in line or "Device ID" in line or set(line.strip()) <= set("-+ "):
            continue
        cells = _cells(line)
        if len(cells) < 6 or not re.match(r"^(eth|lag)", cells[0], re.I):
            continue
        port, dev_id, port_id, sysname, caps = cells[:5]
        chassis_mac = normalize_mac(dev_id) if MAC_ANY.search(dev_id or "") else None
        neighbors.append(Neighbor(
            local_port=port,
            name=sysname or dev_id or "desconocido",
            protocol="LLDP",
            remote_port=port_id or None,
            capabilities=normalize_caps(caps.replace(",", " ")),
            chassis_mac=chassis_mac,
        ))
    return neighbors


def parse_mac(text: str) -> list[MacEntry]:
    out = []
    for line in (text or "").splitlines():
        cells = _cells(line)
        if len(cells) < 4 or not cells[0].isdigit():
            continue
        mac = normalize_mac(cells[1])
        port = cells[3].split()[0] if cells[3] else ""
        if mac and port:
            out.append(MacEntry(mac=mac, port=port, vlan=int(cells[0])))
    return clean_mac_entries(out)


def parse_interfaces(text: str) -> dict[str, Interface]:
    result = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(eth\d+/\d+/\d+|lag\d+)\s+(\S+)\s+(\S+)", line, re.I)
        if not m:
            continue
        phy = m.group(2).lower()
        if phy.startswith("shutdown"):
            status = "disabled"
        elif phy.startswith("up"):
            status = "up"
        else:
            status = "down"
        result[m.group(1).lower()] = Interface(port=m.group(1).lower(), status=status)
    return result


def parse_vlans(text: str, interfaces: dict[str, Interface]) -> dict[int, Vlan]:
    vlans: dict[int, Vlan] = {}
    vid = None
    for line in (text or "").splitlines():
        if m := re.match(r"^\s*VID\s*:\s*(\d+)", line):
            vid = int(m.group(1))
            vlans[vid] = Vlan(vlan_id=vid)
        elif vid is None:
            continue
        elif m := re.match(r"^\s*VLAN Name\s*:\s*(.*)$", line):
            vlans[vid].name = m.group(1).strip() or None
        elif m := re.match(r"^\s*(Untagged|Tagged) Ports\s*:\s*(.*)$", line, re.I):
            for port in expand_ports(m.group(2)):
                iface = interfaces.setdefault(port, Interface(port=port))
                if m.group(1).lower() == "untagged":
                    iface.access_vlan = vid
                elif vid not in iface.tagged_vlans:
                    iface.tagged_vlans.append(vid)
    for iface in interfaces.values():
        iface.tagged_vlans.sort()
        iface.mode = tagging_mode(iface)
    return vlans


def parse_lags(text: str) -> dict[str, list[str]]:
    lags: dict[str, list[str]] = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(\d+)\s*\|\s*[^|]*\|\s*(.*)$", line)
        if m:
            members = expand_ports(m.group(2))
            if members:
                lags[f"lag{m.group(1)}"] = members
    return lags


def apply_info(text: str, vlans: dict[int, Vlan]) -> None:
    """IP de gestión: «Mgmt Intf : VLAN 1» + «IP Address : 192.168.1.210»."""
    mgmt = re.search(r"Mgmt Intf\s*:\s*VLAN\s*(\d+)", text or "", re.I)
    ip = re.search(r"^\s*IP Address\s*:\s*(\S+)", text or "", re.I | re.M)
    if mgmt and ip and IPV4.fullmatch(ip.group(1)):
        vid = int(mgmt.group(1))
        vlans.setdefault(vid, Vlan(vlan_id=vid)).svi_ip = ip.group(1)


def parse(outputs: dict[str, str], platform: str) -> ParsedData:
    data = ParsedData()
    g = Guard(data)
    data.neighbors = g("LLDP", parse_lldp, outputs.get("neighbors_lldp", ""), default=[])
    data.macs = g("tabla MAC", parse_mac, outputs.get("mac", ""), default=[])
    data.arp = g("tabla ARP", generic_arp, outputs.get("arp", ""), default=[])
    data.interfaces = g("estado de puertos", parse_interfaces, outputs.get("interfaces", ""),
                        default={})
    data.vlans = g("VLANs", parse_vlans, outputs.get("vlans", ""), data.interfaces, default={})
    data.lags = g("LAG", parse_lags, outputs.get("lags", ""), default={})
    g("gestión (show info)", apply_info, outputs.get("info", ""), data.vlans)
    # lag1..lag8 siempre aparecen en «show interfaces brief»: solo se dejan los que tienen miembros
    for name in [p for p in data.interfaces if p.startswith("lag") and p not in data.lags]:
        del data.interfaces[name]
    return data

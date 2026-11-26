"""Fotografía del comportamiento de la VISIBILIDAD (red de regresión).

Ejecuta todas las plataformas demo de punta a punta y resume en JSON lo que el usuario ve:
mapeo por puerto, métricas, hallazgos, fabricantes, topología y archivos exportados.
Las pruebas comparan contra tests/golden/visibilidad.json: cualquier diferencia significa que
un cambio alteró la visibilidad.

Regenerar SOLO cuando el cambio de comportamiento sea intencional:
    python tools/update_golden.py
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from netorch.analysis import enrich_with_project_arp, project_summary
from netorch.commands import PLATFORMS
from netorch.engine import DemoSession, Target, run_collection, run_many
from netorch.faceplate import port_cells
from netorch.findings import project_findings
from netorch.oui import vendor_for_row
from netorch.report import build_report_data, export_files
from netorch.storage import Storage
from netorch.topology import build_graph, compute_layout

GOLDEN = Path(__file__).parent / "golden" / "visibilidad.json"
PROJECT = [("cisco_ios", "10.0.0.1"), ("aruba_aoss", "10.0.0.11"),
           ("aruba_aoscx", "10.0.0.12"), ("alcatel_aos", "10.0.0.13")]
ROW_KEYS = ("port", "status", "vlan", "device_type", "category", "name", "mac", "ip", "method",
            "mac_count", "remote_port", "mac_list")


def _rows(rows):
    return [{**{k: r.get(k) for k in ROW_KEYS}, "vendor": vendor_for_row(r)} for r in rows]


def snapshot() -> dict:
    out: dict = {"plataformas": {}, "proyecto": {}}
    with tempfile.TemporaryDirectory() as tmp:
        db = Storage(Path(tmp) / "golden.db")
        # 1) Cada plataforma por separado (incluye las que comparten demo, como cisco_xe)
        for key in PLATFORMS:
            pid = db.create_project(f"p-{key}")
            rid = run_collection(db, pid, Target(host="10.0.0.1", platform=key, username="u"),
                                 ["show version"], session_factory=DemoSession)
            run = db.get_run(rid)
            out["plataformas"][key] = {
                "status": run["status"],
                "hostname": run["hostname"],
                "summary": run["summary"],
                "warnings": [w for w in run["warnings"] if not w.startswith("Origen")],
                "rows": _rows(db.get_port_rows(rid)),
                "raw_commands": [(r["command"], bool(r["ok"])) for r in db.get_raw(rid)],
                "faceplate": [(c["port"], c["style"]) for c in port_cells(db.get_port_rows(rid))],
            }
        # 2) Proyecto completo (cruces entre switches)
        pid = db.create_project("Proyecto")
        run_many(db, pid, [Target(host=ip, platform=p, username="u", name=f"SW{i + 1}")
                           for i, (p, ip) in enumerate(PROJECT)], [], session_factory=DemoSession)
        latest = sorted(db.latest_runs_per_switch(pid), key=lambda r: r["hostname"])
        data = enrich_with_project_arp(db, [(r, db.get_port_rows(r["id"])) for r in latest])
        g = build_graph(data)
        rd = build_report_data(db, latest, "Proyecto", "Proyecto completo")
        files = export_files(db, rd)
        out["proyecto"] = {
            "summary": project_summary(db, pid),
            "ips_cruzadas": sorted((r["port"], r["ip"]) for _, rows in data for r in rows
                                   if r.get("ip_source")),
            "findings": [(f.severity, f.category, f.title, f.switch, f.ports)
                         for f in project_findings(data)],
            "topologia_nodos": sorted((n, d["kind"], d["label"]) for n, d in g.nodes.items()),
            "topologia_enlaces": sorted([list(k), sorted(v["labels"]), v["kind"]]
                                        for k, v in g.edges.items()),
            "layout_completo": sorted(compute_layout(g)) == sorted(g.nodes),
            "reporte_metricas": rd.metrics,
            "archivos_exportados": sorted(k.split("/")[0] for k in files),
        }
    return json.loads(json.dumps(out, sort_keys=True, default=list))

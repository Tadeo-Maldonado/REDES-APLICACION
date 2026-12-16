"""Clases de conexión Netmiko propias, para equipos que Netmiko no trae de fábrica."""
from __future__ import annotations

import re

from netmiko.cisco_base_connection import CiscoSSHConnection

ENTER_BANNER = re.compile(r"Press\s*<\s*Enter\s*>", re.IGNORECASE)


class GrandstreamGWNSSH(CiscoSSHConnection):
    """Grandstream GWN78xx (GWN780x / GWN781x / GWN783x).

    CLI parecida a Cisco (prompt `nombre#`, comandos `show ...`), con dos diferencias:
    - Al entrar muestra un banner y espera «Press <Enter> to continue...» antes del prompt.
    - No tiene `terminal width`; la paginación no se activa en las salidas largas probadas,
      pero se intenta `terminal length 0` por si alguna versión la tiene (se ignora el error).
    """

    def session_preparation(self) -> None:
        data = self._test_channel_read(pattern=r"Press\s*<\s*Enter\s*>|[>#]\s*$")
        if ENTER_BANNER.search(data or ""):
            self.write_channel(self.RETURN)
            self.read_until_pattern(pattern=r"[>#]\s*$", read_timeout=20)
        self.set_base_prompt()
        try:
            self.disable_paging(command="terminal length 0")
        except Exception:      # "Unknown command." en las versiones que no lo tienen
            pass
        self.clear_buffer()


def load_connection_class(path: str):
    """'netorch.connections.GrandstreamGWNSSH' -> la clase."""
    import importlib
    module, _, name = path.rpartition(".")
    return getattr(importlib.import_module(module), name)

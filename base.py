"""Device adapter contract. Support is feature-based: check `capabilities` before calling a method."""
from __future__ import annotations


class AdapterError(Exception):
    pass


class DeviceAdapter:
    name = 'base'
    capabilities: frozenset = frozenset()   # subset of: read, configure, neighbors, metrics, mac_table, arp_table

    def facts(self) -> dict: raise NotImplementedError
    def interfaces(self) -> list[dict]: raise NotImplementedError
    def vlans(self) -> list[dict]: return []
    def neighbors(self) -> list[dict]: return []
    def mac_table(self) -> list[dict]: return []
    def arp_table(self) -> list[dict]: return []
    def metrics(self) -> dict: raise NotImplementedError
    def running_config(self) -> str: raise AdapterError('Configuration retrieval is not supported by this adapter.')
    def apply(self, commands: list[str]) -> str: raise AdapterError('Configuration is not supported by this adapter.')
    can_save = False      # True only when save() really writes the running config to startup config
    def close(self) -> None: pass
    def save(self) -> str: return ''

    def require(self, cap: str) -> None:
        if cap not in self.capabilities:
            raise AdapterError(f"Adapter '{self.name}' does not support '{cap}' on this device.")

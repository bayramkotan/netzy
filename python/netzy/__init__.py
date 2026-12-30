"""netzy: build a network, type device commands, follow every packet.

>>> from netzy import Lab
>>> lab = Lab(template="two-routers")
>>> print(lab.run("R1", "show ip route"))
>>> lab.ping("PC1", "PC2")["received"]
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ._engine import Engine as _Engine

__version__ = "0.0.8"
__all__ = ["Lab", "NetzyError", "__version__"]


class NetzyError(Exception):
    """A request the engine could not carry out."""


class Lab:
    """One network. Every method is one operation of the engine; ``call`` reaches all of them."""

    def __init__(self, name: str | None = None, template: str | None = None):
        self._engine = _Engine()
        self.problems: list[dict] = []
        self.call("new", name=name, template=template)

    @classmethod
    def open(cls, path: str | Path) -> Lab:
        """Read a lab file. ``problems`` lists configuration lines that did not work."""
        lab = cls()
        lab.problems = lab.call("load", lab=json.loads(Path(path).read_text(encoding="utf-8")))["problems"]
        return lab

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps(self.dump(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    def call(self, op: str, **args: Any) -> Any:
        """Any operation by name, for example ``lab.call("power", device="R1", on=False)``."""
        request = {"op": op, **{k: v for k, v in args.items() if v is not None}}
        answer = json.loads(self._engine.call(json.dumps(request)))
        if not answer["ok"]:
            raise NetzyError(answer["error"])
        return answer["result"]

    def dump(self) -> dict:
        """The lab as it is saved."""
        return self.call("dump")

    def state(self, device: str | None = None) -> dict:
        """Everything a user interface draws, of the lab or of one device."""
        return self.call("state", device=device)

    def add(self, kind: str, *names: str, ports: int | None = None) -> None:
        for name in names:
            self.call("add", kind=kind, name=name, ports=ports)

    def remove(self, device: str) -> None:
        self.call("remove", device=device)

    def link(self, a: str, b: str, latency_ms: float | None = None) -> dict:
        """``lab.link("R1:g0/0", "SW1")``: without a port, the first free one."""
        return self.call("link", a=a, b=b, latency_ms=latency_ms)

    def unlink(self, a: str) -> None:
        self.call("unlink", a=a)

    def exec(self, device: str, command: str, session: str | None = None) -> dict:
        """One command line, as typed: output, prompt, error and log messages."""
        return self.call("exec", device=device, command=command, session=session)

    def run(self, device: str, *commands: str) -> str:
        """Command lines in privileged mode. Returns the output; a wrong command raises NetzyError."""
        out = []
        if self.state(device)["kind"] != "host":
            self.exec(device, "end", "python")
            self.exec(device, "enable", "python")
        for line in (part for c in commands for part in c.splitlines()):
            r = self.exec(device, line, "python")
            if r["error"]:
                raise NetzyError(f"{device}: {line}\n{r['output']}")
            if r["output"]:
                out.append(r["output"])
        return "\n".join(out)

    def config(self, device: str) -> str:
        return self.call("config", device=device, compact=True)

    def configure(self, device: str, text: str, replace: bool = False) -> list[dict]:
        """Types a configuration into a device and returns the lines that did not work."""
        return self.call("configure", device=device, text=text, replace=replace)["problems"]

    def ping(self, source: str, to: str, count: int = 5, trace: bool = False) -> dict:
        return self.call("ping", **{"from": source}, to=to, count=count, trace=trace)

    def traceroute(self, source: str, to: str) -> dict:
        return self.call("traceroute", **{"from": source}, to=to)

    def events(self, since: int = 0, limit: int = 1000) -> dict:
        """What happened to frames and interfaces, for an animation: pass the last ``seq`` you have seen."""
        return self.call("events", since=since, limit=limit)

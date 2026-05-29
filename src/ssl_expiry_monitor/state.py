from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class _AlertKey:
    hostname: str
    port: int
    sni: str
    threshold: int
    not_after_iso: str

    @classmethod
    def from_values(
        cls,
        hostname: str,
        port: int,
        sni: str,
        threshold: int,
        not_after_iso: str,
    ) -> _AlertKey:
        return cls(
            hostname=hostname,
            port=port,
            sni=sni,
            threshold=threshold,
            not_after_iso=not_after_iso,
        )

    @classmethod
    def from_json(cls, raw: object) -> _AlertKey | None:
        if not isinstance(raw, dict):
            return None

        try:
            return cls(
                hostname=str(raw["hostname"]),
                port=int(raw["port"]),
                sni=str(raw["sni"]),
                threshold=int(raw["threshold"]),
                not_after_iso=str(raw["not_after_iso"]),
            )
        except (KeyError, TypeError, ValueError):
            return None

    def to_json(self) -> dict[str, Any]:
        return {
            "hostname": self.hostname,
            "port": self.port,
            "sni": self.sni,
            "threshold": self.threshold,
            "not_after_iso": self.not_after_iso,
        }


@dataclass
class AlertState:
    _sent_alerts: set[_AlertKey] = field(default_factory=set)

    @classmethod
    def load(cls, path: Path | str) -> AlertState:
        state_path = Path(path)
        try:
            raw = json.loads(state_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return cls()

        if not isinstance(raw, dict):
            return cls()

        raw_sent_alerts = raw.get("sent_alerts", [])
        if not isinstance(raw_sent_alerts, list):
            return cls()

        sent_alerts = {
            key for item in raw_sent_alerts if (key := _AlertKey.from_json(item)) is not None
        }
        return cls(_sent_alerts=sent_alerts)

    def should_send(
        self,
        hostname: str,
        port: int,
        sni: str,
        threshold: int,
        not_after_iso: str,
    ) -> bool:
        key = _AlertKey.from_values(
            hostname=hostname,
            port=port,
            sni=sni,
            threshold=threshold,
            not_after_iso=not_after_iso,
        )
        return key not in self._sent_alerts

    def mark_sent(
        self,
        hostname: str,
        port: int,
        sni: str,
        threshold: int,
        not_after_iso: str,
    ) -> None:
        self._sent_alerts.add(
            _AlertKey.from_values(
                hostname=hostname,
                port=port,
                sni=sni,
                threshold=threshold,
                not_after_iso=not_after_iso,
            )
        )

    def save(self, path: Path | str) -> None:
        state_path = Path(path)
        state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "sent_alerts": [
                key.to_json()
                for key in sorted(
                    self._sent_alerts,
                    key=lambda item: (
                        item.hostname,
                        item.port,
                        item.sni,
                        item.threshold,
                        item.not_after_iso,
                    ),
                )
            ],
        }
        state_path.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

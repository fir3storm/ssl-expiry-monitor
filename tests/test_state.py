from __future__ import annotations

import json
from pathlib import Path

from ssl_expiry_monitor.state import AlertState


def test_load_missing_state_file_starts_empty(tmp_path: Path) -> None:
    state = AlertState.load(tmp_path / "missing.json")

    assert state.should_send(
        hostname="example.com",
        port=443,
        sni="example.com",
        threshold=30,
        not_after_iso="2026-06-01T00:00:00+00:00",
    )


def test_mark_save_load_round_trip_deduplicates_alert(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    state = AlertState.load(state_path)

    state.mark_sent(
        hostname="example.com",
        port=443,
        sni="example.com",
        threshold=30,
        not_after_iso="2026-06-01T00:00:00+00:00",
    )
    state.save(state_path)

    loaded = AlertState.load(state_path)

    assert not loaded.should_send(
        hostname="example.com",
        port=443,
        sni="example.com",
        threshold=30,
        not_after_iso="2026-06-01T00:00:00+00:00",
    )


def test_deduplication_is_threshold_specific() -> None:
    state = AlertState()
    state.mark_sent(
        hostname="example.com",
        port=443,
        sni="example.com",
        threshold=30,
        not_after_iso="2026-06-01T00:00:00+00:00",
    )

    assert state.should_send(
        hostname="example.com",
        port=443,
        sni="example.com",
        threshold=14,
        not_after_iso="2026-06-01T00:00:00+00:00",
    )


def test_renewed_certificate_can_alert_again() -> None:
    state = AlertState()
    state.mark_sent(
        hostname="example.com",
        port=443,
        sni="example.com",
        threshold=30,
        not_after_iso="2026-06-01T00:00:00+00:00",
    )

    assert state.should_send(
        hostname="example.com",
        port=443,
        sni="example.com",
        threshold=30,
        not_after_iso="2026-09-01T00:00:00+00:00",
    )


def test_load_corrupt_state_file_starts_empty(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    state_path.write_text("{not json", encoding="utf-8")

    state = AlertState.load(state_path)

    assert state.should_send(
        hostname="example.com",
        port=443,
        sni="example.com",
        threshold=30,
        not_after_iso="2026-06-01T00:00:00+00:00",
    )


def test_load_malformed_state_shape_starts_empty(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    state_path.write_text('{"sent_alerts": 1}', encoding="utf-8")

    state = AlertState.load(state_path)

    assert state.should_send(
        hostname="example.com",
        port=443,
        sni="example.com",
        threshold=30,
        not_after_iso="2026-06-01T00:00:00+00:00",
    )


def test_save_writes_json_state_file(tmp_path: Path) -> None:
    state_path = tmp_path / "nested" / "state.json"
    state = AlertState()
    state.mark_sent(
        hostname="example.com",
        port=443,
        sni="example.com",
        threshold=30,
        not_after_iso="2026-06-01T00:00:00+00:00",
    )

    state.save(state_path)

    saved = json.loads(state_path.read_text(encoding="utf-8"))
    assert saved["version"] == 1
    assert saved["sent_alerts"]

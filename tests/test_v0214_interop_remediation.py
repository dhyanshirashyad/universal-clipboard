"""V0.21.4 Interoperability, Long-Path, Capability Advertisement, and Version Tests (M06, M07, M09, L01)."""

from __future__ import annotations

import logging
from pathlib import Path
import tomllib

import pytest

import uclip
from uclip.app.controller import ApplicationController
from uclip.clipboard.base import AdapterCapabilities, ClipboardFormatKind
from uclip.clipboard.virtual import VirtualClipboardAdapter
from uclip.config import AppConfig
from uclip.files.staging import StagingManager
from uclip.history.store import HistoryStore
from uclip.network.capabilities import HTML_PROFILE, IMAGE_PROFILE, TEXT_PROFILE
from uclip.network.relay import RelayError, RelayServer
from uclip.storage.secret_store import create_secret_store


def _cfg(tmp_path, name: str, **extra) -> AppConfig:
    defaults = dict(
        device_name=name,
        data_dir=tmp_path / name,
        listen_host="127.0.0.1",
        listen_port=0,
        clipboard_backend="virtual",
        enable_mdns=False,
        local_copy_guard_seconds=0,
        privacy_log_enabled=False,
    )
    defaults.update(extra)
    return AppConfig(**defaults)


def test_l01_long_path_history_and_file_staging(tmp_path):
    """L01: History CAS blobs and file staging succeed under >130-char Windows root paths."""
    long_root = tmp_path / ("very_long_segment_" * 7)
    long_root.mkdir(parents=True, exist_ok=True)
    assert len(str(long_root)) > 125

    store = HistoryStore(
        history_dir=long_root / "history",
        secret_store=create_secret_store(long_root / "sec"),
        encrypt_at_rest=True,
        logger=logging.getLogger("test.l01"),
    )
    try:
        with store._conn:  # noqa: SLF001
            sha, enc_len = store._write_cas_blob(store._conn, b"long-path-history-payload", kind="blob")  # noqa: SLF001
        assert enc_len > 0
        blob_path = store._blob_path(sha, kind="blob")  # noqa: SLF001
        assert blob_path.exists()
    finally:
        store.close()

    staging = StagingManager(long_root / "staging")
    inc = staging.prepare_incomplete_dir("t_long_01", 1024)
    nested = inc / ("nested_dir_" * 4) / "file.txt"
    nested.parent.mkdir(parents=True, exist_ok=True)
    nested.write_text("ok", encoding="utf-8")
    assert nested.read_text(encoding="utf-8") == "ok"


def test_m07_capability_advertisement_matches_backend(tmp_path):
    """M07: Transport only advertises HTML/IMAGE profiles when the actual backend supports them."""
    cb = VirtualClipboardAdapter("TextOnlyBackend")
    cb.capabilities = lambda: AdapterCapabilities(  # type: ignore[method-assign]
        backend_name="text_only",
        platform_family="linux",
        change_detection="poll",
        supports_privacy_markers=False,
        verified_in_current_env=True,
        supported_formats=(ClipboardFormatKind.PLAIN_TEXT.value,),
    )
    ctrl = ApplicationController(_cfg(tmp_path, "LinuxTextOnly", history_enabled=False), clipboard_adapter=cb, log_level=logging.ERROR)
    feats = set(ctrl.transport._local_features)  # noqa: SLF001
    assert TEXT_PROFILE in feats
    assert HTML_PROFILE not in feats
    assert IMAGE_PROFILE not in feats


def test_m09_version_metadata_synchronized():
    """M09: Package, pyproject, and Windows file version info are synchronized to 0.21.4."""
    root = Path(__file__).resolve().parents[1]
    assert uclip.__version__ == "0.21.4"
    pyproj = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproj["project"]["version"] == "0.21.4"
    fvi = (root / "packaging" / "file_version_info.txt").read_text(encoding="utf-8")
    assert "0.21.4.0" in fvi


def test_safeguard_non_loopback_relay_requires_tls():
    """Safeguard: Non-loopback RelayServer refuses to start without TLS ssl_context."""
    with pytest.raises(RelayError, match="ssl_context"):
        RelayServer("0.0.0.0", 0, ssl_context=None)

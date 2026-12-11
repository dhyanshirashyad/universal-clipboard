"""Ensure Tkinter variables and asyncio coroutines finalize deterministically between tests."""

from __future__ import annotations

import gc
import subprocess

import pytest


@pytest.fixture(autouse=True)
def _deterministic_gc_between_tests():
    yield
    gc.collect()


@pytest.fixture
def stop_packaged_process():
    """Clean up the one-file PyInstaller bootloader and GUI child."""
    def stop(process: subprocess.Popen) -> None:
        if process.poll() is None:
            subprocess.run(
                ["taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
                check=True,
                capture_output=True,
                timeout=10,
            )
        process.wait(timeout=3)

    return stop

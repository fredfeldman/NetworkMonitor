"""Shared test setup: every test gets its own throwaway data folder."""
from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from netmonitor.core import config, db

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


class DataDirTest(unittest.TestCase):
    """Points netmon at an empty temporary data folder with default settings."""

    legacy_files: tuple[str, ...] = ()   # fixtures/legacy/* to copy in before the database opens

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.data = Path(self._tmp.name)
        for name in self.legacy_files:
            shutil.copy(FIXTURES / "legacy" / name, self.data / name)
        self._old_dir = config.data_dir()
        config.set_data_dir(self.data)
        config.reset()
        db.forget_ready()

    def tearDown(self):
        config.set_data_dir(self._old_dir)
        config.reset()
        db.forget_ready()
        self._tmp.cleanup()

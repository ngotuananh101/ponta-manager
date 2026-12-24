"""Regression tests for scheduler path isolation and shared file locks."""
import contextlib
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import ponta_console as p


class SecurityTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        self.stack.enter_context(patch.object(p, "LOCK_DIR", self.directory))

    def test_lock_rejects_unsafe_names_and_entries(self):
        target = self.directory / "target"
        target.write_text("unchanged")
        (self.directory / "link.lock").symlink_to(target)
        os.mkfifo(self.directory / "fifo.lock", 0o600)
        loose = self.directory / "loose.lock"
        loose.touch()
        loose.chmod(0o666)
        os.link(target, self.directory / "hard.lock")
        for name in ("../outside", "link", "fifo", "loose", "hard"):
            with self.subTest(name=name), self.assertRaises((p.Error, OSError)):
                with p.lock(name):
                    self.fail("Unsafe lock acquired")
        self.assertEqual(target.read_text(), "unchanged")

    def test_lock_requires_private_directory(self):
        self.directory.chmod(0o755)
        with self.assertRaises(p.Error):
            with p.lock("unsafe-directory"):
                self.fail("Insecure directory accepted")
        self.assertFalse((self.directory / "unsafe-directory.lock").exists())

    def test_lock_preserves_name_and_exclusion(self):
        with p.lock("safe"):
            self.assertTrue((self.directory / "safe.lock").is_file())
            with self.assertRaises(p.Error):
                with p.lock("safe"):
                    self.fail("Already-locked file acquired")
        with p.lock("safe"):
            pass

    def test_scheduler_uses_fixed_paths(self):
        with patch.multiple(p, UNIT=self.directory, HOOK=self.directory / "hook.conf"):
            for job in p.JOBS:
                self.assertEqual(set(p.unit_paths(job)), set(p.unit_files(job, "daily", True)))
            for invalid in ("../outside", "/etc/passwd", "docker/../ipsum"):
                with self.subTest(job=invalid), self.assertRaises(p.Error):
                    p.unit_paths(invalid)

    def test_generated_content_cannot_add_a_write_target(self):
        with contextlib.ExitStack() as stack:
            for key, value in dict(
                UNIT=self.directory, root=lambda: None,
                lock=lambda *args: contextlib.nullcontext(),
                rotation=lambda *args: {}, run=lambda *args, **kwargs: "",
                prerequisite=lambda *args: "OK", validate_calendar=lambda *args: "",
                install_app=lambda: None, enabled=lambda *args: True,
                active=lambda *args: True,
                transaction=lambda *args: contextlib.nullcontext(),
                check_units=lambda *args: None
            ).items():
                stack.enter_context(patch.object(p, key, value))
            files = p.unit_files("docker", "daily", False)
            outside = self.directory / "unexpected"
            files[outside] = "must not be written"
            with patch.object(p, "unit_files", return_value=files):
                p.configure("install", "docker")
            self.assertFalse(outside.exists())
            self.assertTrue(all(path.exists() for path in p.unit_paths("docker")))

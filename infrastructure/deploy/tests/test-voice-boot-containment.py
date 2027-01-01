#!/usr/bin/env python3
"""Descriptor lifetimes and the retirement preflight of the real voice-boot-containment.py."""
import importlib.util
import os
from pathlib import Path
import shutil
import tempfile
import types
import unittest
import unittest.mock

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("voice_boot_containment", HERE.parent / "voice-boot-containment.py")
containment = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(containment)


def open_count():
    return len(os.listdir("/dev/fd"))


class AssociationStoreDescriptors(unittest.TestCase):
    def setUp(self):
        # The store refuses group- or world-writable ancestry (such as /tmp),
        # so the fixture lives beside this file, under the owner's checkout.
        self.root = Path(tempfile.mkdtemp(dir=HERE))
        self.addCleanup(shutil.rmtree, self.root)
        self.root.chmod(0o755)
        for part in self.root.parents:
            info = part.stat()
            if info.st_mode & 0o022 or info.st_uid not in (0, os.geteuid()):
                if os.environ.get("CI"):
                    self.fail(f"untrusted ancestry {part}: CI must run this suite")
                self.skipTest(f"untrusted ancestry {part}")
        self.lock = self.root / ".deploy-transaction.lock"
        self.lock.touch(mode=0o600)

    def test_open_close_and_recheck_balance(self):
        before = open_count()
        store = containment.AssociationStore(str(self.lock))
        pinned = open_count()
        self.assertGreater(pinned, before)  # positive control: setup pins descriptors
        for _ in range(3):
            store.recheck()
        self.assertEqual(open_count(), pinned)
        store.close()
        self.assertEqual(open_count(), before)

    def test_refused_setup_closes_what_it_opened(self):
        self.lock.chmod(0o666)
        before = open_count()
        with self.assertRaisesRegex(containment.Refusal, "untrusted deployment lock"):
            containment.AssociationStore(str(self.lock))
        self.assertEqual(open_count(), before)

    def test_refused_recheck_keeps_pinned_and_closes_its_own(self):
        store = containment.AssociationStore(str(self.lock))
        self.addCleanup(store.close)
        pinned = open_count()
        identities = iter([(1, 1), (2, 2)])
        with unittest.mock.patch.object(containment, "namespace_identity", lambda _fd: next(identities)):
            with self.assertRaisesRegex(containment.Refusal, "deployment parent replaced"):
                store.recheck()
        self.assertEqual(open_count(), pinned)
        store.recheck()  # the pinned descriptors are still valid


class RetirementPreflight(unittest.TestCase):
    """A media plane that lost one health check must get the time for the next one."""

    def preflight(self, transport):
        """Return the route and the number of observations; `transport` has one answer per observation."""
        self.closed, clock = 0, iter(range(0, 1000, 10))
        answers = iter(transport)

        def observe(_identity, slot, _project):
            self.opened += 1
            body = {"voiceEnforcementProtocol": 4, "voiceEnforcementTransportOK": next(answers), "nodeBootId": "boot"}
            return types.SimpleNamespace(ready_body=body, boot="boot", slot=slot, physical_error=OSError(),
                                         close=self.count_close)

        self.opened = 0
        args = types.SimpleNamespace(container_id="c", slot="media-plane", compose_project="p")
        with unittest.mock.patch.object(containment, "ContainerObservation", observe), \
                unittest.mock.patch.object(containment.time, "monotonic", lambda: next(clock)), \
                unittest.mock.patch.object(containment.time, "sleep"):
            return containment.retirement_preflight(args)

    def count_close(self):
        self.closed += 1

    def test_waits_for_the_next_health_check(self):
        self.assertEqual(self.preflight([False, False, True]), "graceful")
        self.assertEqual((self.opened, self.closed), (3, 3))

    def test_still_refuses_when_the_transport_stays_away(self):
        with self.assertRaisesRegex(containment.OperatorRefusal, "no live protocol-4 transport"):
            self.preflight([False] * 10)
        self.assertEqual((self.opened, self.closed), (3, 3))

    def test_other_refusals_end_at_once(self):
        refused = unittest.mock.Mock(side_effect=containment.OperatorRefusal("no boot identity"))
        args = types.SimpleNamespace(container_id="c", slot="media-plane", compose_project="p")
        with unittest.mock.patch.object(containment, "ContainerObservation", refused):
            with self.assertRaisesRegex(containment.OperatorRefusal, "no boot identity"):
                containment.retirement_preflight(args)
        refused.assert_called_once()


if __name__ == "__main__":
    unittest.main()

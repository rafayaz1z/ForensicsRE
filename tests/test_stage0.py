import json
import shutil
import tempfile
import unittest
from pathlib import Path

from forensicsre.core import addons, coverage, packs
from forensicsre.core.case import Case
from forensicsre.core.custody import CustodyLog
from forensicsre.core.findings import FindingStore
from forensicsre.core.hashing import hash_bytes, hash_file

PROJECT = Path(__file__).resolve().parent.parent


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)


class HashingTests(Base):
    def test_known_values(self):
        self.assertEqual(hash_bytes(b"abc")["sha256"],
                         "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        self.assertEqual(hash_bytes(b"abc")["md5"], "900150983cd24fb0d6963f7d28e17f72")

    def test_file_matches_bytes(self):
        f = self.tmp / "a.bin"
        f.write_bytes(b"abc" * 1000)
        self.assertEqual(hash_file(f), hash_bytes(b"abc" * 1000))


class CustodyTests(Base):
    def make(self):
        log = CustodyLog(self.tmp / "c.jsonl", "tester")
        for i in range(4):
            log.record("step", {"n": i})
        return log

    def test_intact_chain(self):
        ok, _, count = self.make().verify()
        self.assertTrue(ok)
        self.assertEqual(count, 4)

    def test_edit_is_detected(self):
        log = self.make()
        lines = log.path.read_text(encoding="utf-8").splitlines()
        entry = json.loads(lines[1])
        entry["detail"]["n"] = 99
        lines[1] = json.dumps(entry, sort_keys=True, separators=(",", ":"))
        log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertFalse(log.verify()[0])

    def test_deleted_entry_is_detected(self):
        log = self.make()
        lines = log.path.read_text(encoding="utf-8").splitlines()
        del lines[1]
        log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertFalse(log.verify()[0])

    def test_reordered_entries_are_detected(self):
        log = self.make()
        lines = log.path.read_text(encoding="utf-8").splitlines()
        lines[1], lines[2] = lines[2], lines[1]
        log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.assertFalse(log.verify()[0])


class CaseTests(Base):
    def test_authorization_required(self):
        with self.assertRaises(PermissionError):
            Case.create(self.tmp, "CASE-1", "Examiner", "t", authorized=False)
        self.assertFalse((self.tmp / "cases" / "CASE-1").exists())

    def test_bad_case_id_rejected(self):
        for bad in ("../x", "a/b", "", "x"):
            with self.assertRaises(ValueError):
                Case.create(self.tmp, bad, "Examiner", "t", authorized=True)

    def test_duplicate_case_rejected(self):
        Case.create(self.tmp, "CASE-1", "Examiner", "t", authorized=True)
        with self.assertRaises(FileExistsError):
            Case.create(self.tmp, "CASE-1", "Examiner", "t", authorized=True)

    def test_creation_is_logged(self):
        case = Case.create(self.tmp, "CASE-1", "Examiner", "t", authorized=True)
        actions = [e["action"] for e in case.custody.entries()]
        self.assertEqual(actions, ["case_created", "authorization_confirmed"])
        self.assertTrue(case.custody.verify()[0])


class EvidenceTests(Base):
    def test_add_and_detect_change(self):
        case = Case.create(self.tmp, "CASE-1", "Examiner", "t", authorized=True)
        evidence = self.tmp / "disk.img"
        evidence.write_bytes(b"original evidence")
        item = case.evidence.add(evidence, "test")
        self.assertEqual(item["id"], "E001")
        self.assertEqual(item["sha256"], hash_bytes(b"original evidence")["sha256"])
        self.assertTrue(case.evidence.verify()[0]["ok"])
        evidence.write_bytes(b"original evidencX")
        self.assertFalse(case.evidence.verify()[0]["ok"])
        self.assertTrue(case.custody.verify()[0])

    def test_missing_evidence_rejected(self):
        case = Case.create(self.tmp, "CASE-1", "Examiner", "t", authorized=True)
        with self.assertRaises(FileNotFoundError):
            case.evidence.add(self.tmp / "nope.img")

    def test_evidence_file_is_not_modified(self):
        case = Case.create(self.tmp, "CASE-1", "Examiner", "t", authorized=True)
        evidence = self.tmp / "disk.img"
        evidence.write_bytes(b"data" * 100)
        before = (evidence.stat().st_mtime_ns, evidence.read_bytes())
        case.evidence.add(evidence)
        case.evidence.verify()
        self.assertEqual(before, (evidence.stat().st_mtime_ns, evidence.read_bytes()))


class FindingsTests(Base):
    def test_add_and_list(self):
        store = FindingStore(self.tmp / "f.jsonl")
        f = store.add("Logs cleared", severity="high", source="test", not_checked=["backup logs"])
        self.assertEqual(f.id, "F0001")
        self.assertEqual(store.all()[0].not_checked, ["backup logs"])

    def test_validation(self):
        store = FindingStore(self.tmp / "f.jsonl")
        with self.assertRaises(ValueError):
            store.add("x", severity="scary")
        with self.assertRaises(ValueError):
            store.add("x", confidence="certain")
        with self.assertRaises(ValueError):
            store.add("  ")


class LoaderTests(Base):
    def test_all_addon_manifests_valid(self):
        items = addons.list_addons(PROJECT)
        self.assertEqual(len(items), 27)  # threat_intelligence (Planned) since 2026-12-17
        self.assertEqual([i["id"] for i in items if "error" in i], [])

    def test_content_review_is_reserved_and_empty(self):
        item = next(i for i in addons.list_addons(PROJECT) if i["id"] == "content_review")
        self.assertEqual(item["status"], "reserved")
        self.assertEqual(list((PROJECT / "addons" / "content_review").iterdir()),
                         [PROJECT / "addons" / "content_review" / "addon.json"])

    def test_slots_present(self):
        ids = {s["id"] for s in addons.list_slots(PROJECT)}
        self.assertEqual(ids, {"memory_capture", "cloud_connectors", "team_workers", "validators", "model_packs"})

    def test_pack_install_and_downgrade_refused(self):
        root = self.tmp / "proj"
        root.mkdir()
        src = self.tmp / "src"
        src.mkdir()
        manifest = {"id": "win10-maps", "type": "version", "name": "Win10 maps", "version": "1.0.0", "description": "d"}
        (src / "pack.json").write_text(json.dumps(manifest), encoding="utf-8")
        packs.install_pack(root, src)
        self.assertEqual(packs.snapshot(root), {"win10-maps": "1.0.0"})
        with self.assertRaises(ValueError):
            packs.install_pack(root, src)  # same version
        manifest["version"] = "1.1.0"
        (src / "pack.json").write_text(json.dumps(manifest), encoding="utf-8")
        packs.install_pack(root, src)
        self.assertEqual(packs.snapshot(root), {"win10-maps": "1.1.0"})
        manifest["version"] = "0.9.0"
        (src / "pack.json").write_text(json.dumps(manifest), encoding="utf-8")
        with self.assertRaises(ValueError):
            packs.install_pack(root, src)

    def test_invalid_pack_rejected(self):
        src = self.tmp / "bad"
        src.mkdir()
        (src / "pack.json").write_text(json.dumps({"id": "x", "type": "nonsense"}), encoding="utf-8")
        with self.assertRaises(ValueError):
            packs.install_pack(self.tmp, src)

    def test_custody_records_pack_versions(self):
        root = self.tmp / "proj"
        shutil.copytree(PROJECT / "packs", root / "packs")
        case = Case.create(root, "CASE-1", "Examiner", "t", authorized=True)
        # Stage 1e added the capabilities-core rule pack; every installed pack must be recorded.
        self.assertEqual(case.custody.entries()[0]["packs"],
                         {"network-checks": "0.12.0", "starter-guides": "0.3.1", "capabilities-core": "0.8.0", "ordinal-names": "0.1.0",  # 0.6.0 and ordinal-names: branch pe-elf-gaps
                          "windows-and-scan-guides": "0.1.4"})  # the second guide pack since 2026-12-18
                          # 0.5.0 since G6 6e-5; guides 0.3.1 since 2026-12-13 (0.3.0 since 2b, 0.2.0 since 3g)


class BoardTests(unittest.TestCase):
    def test_board_statuses_valid_and_honest(self):
        rows = coverage.build_board(PROJECT)
        self.assertTrue(all(r["status"] in coverage.ORDER for r in rows))
        counts = coverage.summary(rows)
        self.assertEqual(counts["complete"], 2)      # hashing, custody log
        self.assertGreaterEqual(counts["reserved"], 5)
        self.assertIn("Reserved", coverage.render_text(rows))


if __name__ == "__main__":
    unittest.main()

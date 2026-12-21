"""Unit tests for corpus_runner verify / pack."""
from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import tomllib
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import corpus_runner as cr  # noqa: E402

# Built at runtime so this file never contains literal PII-looking text.
EMAIL = "user" + "@" + "example.org"
HOME_PATH = "/" + "home" + "/someone/project"
DRIVE_PATH = "D" + ":\\" + "work\\board"
UNC_PATH = "\\\\" + "server\\share"

MANIFEST_HEAD = """\
schema_version = 1

[policy]
license_whitelist = ["MIT", "BSD-2-Clause", "BSD-3-Clause", "0BSD", "CC0-1.0", "CC-BY-3.0", "CC-BY-4.0", "Apache-2.0", "CERN-OHL-P-2.0", "CC-BY-SA-3.0", "CC-BY-SA-4.0", "CERN-OHL-S-2.0", "CERN-OHL-W-2.0"]
notice_required = ["CC-BY-3.0", "CC-BY-4.0", "CC-BY-SA-3.0", "CC-BY-SA-4.0", "Apache-2.0", "CERN-OHL-P-2.0", "CERN-OHL-S-2.0", "CERN-OHL-W-2.0"]
share_alike = ["CC-BY-SA-3.0", "CC-BY-SA-4.0", "CERN-OHL-S-2.0", "CERN-OHL-W-2.0"]
categories = ["kicad", "eagle", "altium", "easyeda-legacy"]
min_boards_per_category = 3
min_boards_total = 12
min_truth_facts = 3
max_board_zip_bytes = 20971520
max_member_bytes = 134217728
max_total_uncompressed_bytes = 268435456
max_members = 4096
max_compression_ratio = 200
forbidden_keywords = ["Confidential", "Proprietary", "ITAR", "EAR99", "Export Controlled", "Internal Use Only", "NDA"]

[policy.category_eda]
kicad = ["kicad"]
eagle = ["eagle"]
altium = ["altium", "circuitmaker", "protel"]
easyeda-legacy = ["easyeda", "diptrace", "allegro", "orcad", "siemens", "designspark"]

[facts.copper_layer_count]
unit = "count"
description = "Number of copper layers in the board stack-up."

[facts.total_hits]
unit = "count"
description = "Drill hits across all Excellon files."

[facts.file_count]
unit = "count"
description = "Number of file members in board.zip."
"""

POLICY = tomllib.loads(MANIFEST_HEAD)["policy"]
VOCAB = tomllib.loads(MANIFEST_HEAD)["facts"]
BOARD_ID = "kicad-test-board"
COMMIT = "0123456789abcdef0123456789abcdef01234567"
REPO = "https://github.com/example/board"

DEFAULT_MEMBERS = {
    "test-F_Cu.gbr": b"%FSLAX46Y46*%\n%MOMM*%\n%TF.FileFunction,Copper,L1,Top*%\nX0Y0D02*\nX1000000Y0D01*\nM02*\n",
    "test-B_Cu.gbr": b"%FSLAX46Y46*%\n%MOMM*%\n%TF.FileFunction,Copper,L2,Bot*%\nX0Y0D02*\nX0Y1000000D01*\nM02*\n",
    "test.drl": b"M48\nMETRIC\nT1C0.300\n%\nT1\nX1.0Y1.0\nX2.0Y2.0\nX3.0Y3.0\nM30\n",
}


def toml_value(v: object) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        return json.dumps(v)
    if isinstance(v, list):
        return "[" + ", ".join(toml_value(x) for x in v) + "]"
    raise TypeError(type(v))


def toml_dumps(doc: dict) -> str:
    """Tiny TOML writer for flat tables plus arrays of tables."""
    lines = []
    arrays = {}
    for k, v in doc.items():
        if isinstance(v, list) and v and all(isinstance(x, dict) for x in v):
            arrays[k] = v
        else:
            lines.append(f"{k} = {toml_value(v)}")
    for k, items in arrays.items():
        for item in items:
            lines.append("")
            lines.append(f"[[{k}]]")
            lines.extend(f"{ik} = {toml_value(iv)}" for ik, iv in item.items())
    return "\n".join(lines) + "\n"


def default_truth(board_id: str = BOARD_ID) -> dict:
    return {
        "schema_version": 2,
        "board": board_id,
        "facts": [
            {"name": "copper_layer_count", "expect": 2, "source": "two X2 copper FileFunction attributes"},
            {"name": "total_hits", "expect": 3, "source": "three coordinate lines in test.drl"},
            {"name": "file_count", "expect": 3, "source": "three zip members"},
        ],
    }


def make_corpus(tmp: Path, license: str = "MIT", members: dict | None = None, *, notice: str | None = None,
                truth: dict | None = None, manifest_boards: list | None = None, **meta_overrides) -> Path:
    """Build a corpus with one valid board; overrides with value None delete the key."""
    corpus = tmp / "corpus"
    board = corpus / "boards" / BOARD_ID
    stage = tmp / "stage"
    stage.mkdir(parents=True)
    board.mkdir(parents=True)
    for name, data in (members or DEFAULT_MEMBERS).items():
        (stage / name).write_bytes(data)
    listing = cr.deterministic_zip(stage, board / "board.zip")
    files = [{"member": m, "sha256": s, "upstream_path": f"gerbers/{m}", "upstream_sha256": s} for m, s in listing]
    meta = {
        "schema_version": 1,
        "id": BOARD_ID,
        "title": "Test board",
        "eda": "kicad",
        "eda_version": "9.0.0",
        "eda_version_source": "test-F_Cu.gbr: synthetic",
        "category": "kicad",
        "source_repo": REPO,
        "source_commit": COMMIT,
        "source_url": f"{REPO}/tree/{COMMIT}/gerbers",
        "license": license,
        "license_url": f"{REPO}/blob/{COMMIT}/LICENSE",
        "license_evidence": "LICENSE at the pinned commit",
        "attribution": "Example Project",
        "retrieved": "2026-12-21",
        "packaging": "repacked",
        "upstream_sha256": cr.upstream_listing_sha256(files),
        "board_zip_sha256": cr.sha256_file(board / "board.zip"),
        "files": files,
    }
    for k, v in meta_overrides.items():
        if v is None:
            meta.pop(k, None)
        else:
            meta[k] = v
    (board / "meta.toml").write_text(toml_dumps(meta))
    (board / "truth.toml").write_text(toml_dumps(truth or default_truth()))
    (board / "LICENSE").write_text("Permission is hereby granted, free of charge.\n")
    if notice is not None:
        (board / "NOTICE").write_text(notice)
    boards = manifest_boards
    if boards is None:
        boards = [{"id": BOARD_ID, "eda": "kicad", "category": "kicad", "path": f"boards/{BOARD_ID}"}]
    text = MANIFEST_HEAD + "".join(
        "\n[[boards]]\n" + "".join(f"{k} = {toml_value(v)}\n" for k, v in b.items()) for b in boards
    )
    (corpus / "manifest.toml").write_text(text)
    return corpus


def codes(problems) -> set[str]:
    return {p.code for p in problems}


def write_zip(path: Path, entries: list[tuple]) -> Path:
    """entries: (name, data) or (ZipInfo, data)."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return path


class TmpCase(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def board_problems(self, *args, **kwargs) -> set[str]:
        corpus = make_corpus(self.tmp, *args, **kwargs)
        _, problems = cr.verify_corpus(corpus, [BOARD_ID])
        return codes(problems)


class ValidBoardTests(TmpCase):
    def test_valid_board_ok(self):
        corpus = make_corpus(self.tmp)
        n, problems = cr.verify_corpus(corpus, [BOARD_ID])
        self.assertEqual(n, 1)
        self.assertEqual(problems, [])

    def test_valid_board_cli_exit_zero(self):
        corpus = make_corpus(self.tmp)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cr.main(["verify", "--corpus", str(corpus), "--boards", BOARD_ID])
        self.assertEqual(rc, 0)
        self.assertEqual(out.getvalue().splitlines()[-1], "verify: 1 boards, 0 problems")

    def test_cc_by_with_notice_ok(self):
        notice = f"Test board\nLicense: CC-BY-4.0\nSource: {REPO}/tree/{COMMIT}\nUnmodified.\n"
        self.assertEqual(self.board_problems(license="CC-BY-4.0", notice=notice), set())

    def test_upstream_zip_ok(self):
        corpus = make_corpus(self.tmp)
        meta_path = corpus / "boards" / BOARD_ID / "meta.toml"
        meta = tomllib.loads(meta_path.read_text())
        meta["packaging"] = "upstream-zip"
        meta["upstream_sha256"] = meta["board_zip_sha256"]
        for f in meta["files"]:
            f["upstream_path"] = f"gerbers/board.zip!/{f['member']}"
        meta_path.write_text(toml_dumps(meta))
        _, problems = cr.verify_corpus(corpus, [BOARD_ID])
        self.assertEqual(problems, [])


class PiiTests(TmpCase):
    def test_pii_email(self):
        self.assertIn("pii_email", codes(cr.scan_pii(f"G04 by {EMAIL}*".encode(), "x", "b")))

    def test_pii_unix_home(self):
        self.assertIn("pii_home_path", codes(cr.scan_pii(f"G04 {HOME_PATH}/a.kicad_pcb*".encode(), "x", "b")))

    def test_pii_drive_path(self):
        self.assertIn("pii_drive_path", codes(cr.scan_pii(f"G04 {DRIVE_PATH}*".encode(), "x", "b")))

    def test_pii_unc_path(self):
        self.assertIn("pii_unc_path", codes(cr.scan_pii(f"G04 {UNC_PATH}*".encode(), "x", "b")))

    def test_pii_owner_attr(self):
        self.assertIn("pii_owner_attr", codes(cr.scan_pii(b'"TJ.B_Owner": "x"', "x", "b")))

    def test_pii_no_false_positive(self):
        data = b"https://example.org/x\n%FSLAX46Y46*%\n;FILE_FORMAT=4:4\nG04 Date: 2024/01/01*\n"
        self.assertEqual(cr.scan_pii(data, "x", "b"), [])

    def test_pii_in_member_detected_by_verify(self):
        members = dict(DEFAULT_MEMBERS)
        members["test-F_Cu.gbr"] = members["test-F_Cu.gbr"] + f"G04 {EMAIL}*\n".encode()
        self.assertIn("pii_email", self.board_problems(members=members))


class KeywordTests(TmpCase):
    def test_keyword_in_member(self):
        members = dict(DEFAULT_MEMBERS)
        members["test.drl"] = b"M48\n; CONFIDENTIAL board\n%\nM30\n"
        self.assertIn("forbidden_keyword", self.board_problems(members=members))

    def test_keyword_in_license_not_reported(self):
        corpus = make_corpus(self.tmp)
        (corpus / "boards" / BOARD_ID / "LICENSE").write_text("Proprietary rights are not granted.\n")
        _, problems = cr.verify_corpus(corpus, [BOARD_ID])
        self.assertNotIn("forbidden_keyword", codes(problems))

    def test_keyword_word_boundary(self):
        self.assertEqual(cr.scan_keywords(b"STANDARD AGENDA", "x", ["NDA"], "b"), [])


class ZipTests(TmpCase):
    def check(self, path: Path, **policy_overrides) -> set[str]:
        policy = dict(POLICY, **policy_overrides)
        problems, _ = cr.check_zip(path, policy, "b")
        return codes(problems)

    def test_zip_dotdot_member(self):
        self.assertIn("zip_unsafe_path", self.check(write_zip(self.tmp / "a.zip", [("../evil.gbr", b"x")])))

    def test_zip_absolute_member(self):
        self.assertIn("zip_unsafe_path", self.check(write_zip(self.tmp / "a.zip", [("/abs.gbr", b"x")])))

    def test_zip_nested_by_extension(self):
        self.assertIn("zip_nested_archive", self.check(write_zip(self.tmp / "a.zip", [("inner.zip", b"not really")])))

    def test_zip_nested_by_magic(self):
        self.assertIn("zip_nested_archive", self.check(write_zip(self.tmp / "a.zip", [("inner.gbr", b"\x1f\x8b\x08\x00rest")])))

    def test_encrypted_flag_detected(self):
        path = write_zip(self.tmp / "enc.zip", [("secret.gbr", b"G04 data*\nM02*\n")])
        raw = bytearray(path.read_bytes())
        for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            i = raw.find(sig)
            self.assertGreaterEqual(i, 0)
            flag = int.from_bytes(raw[i + off:i + off + 2], "little") | 0x1
            raw[i + off:i + off + 2] = flag.to_bytes(2, "little")
        path.write_bytes(bytes(raw))
        with zipfile.ZipFile(path) as zf:
            self.assertTrue(zf.infolist()[0].flag_bits & 0x1)
        with mock.patch.object(zipfile.ZipFile, "open") as opened:
            problems, _ = cr.check_zip(path, POLICY, "b")
        self.assertIn("zip_encrypted", codes(problems))
        opened.assert_not_called()

    def test_zip_symlink_member(self):
        info = zipfile.ZipInfo("link.gbr")
        info.create_system = 3
        info.external_attr = 0o120777 << 16
        self.assertIn("zip_symlink_member", self.check(write_zip(self.tmp / "a.zip", [(info, b"target")])))

    def test_zip_compression_ratio(self):
        path = write_zip(self.tmp / "a.zip", [("big.gbr", b"G04 x*\n" * 2000)])
        self.assertIn("zip_ratio", self.check(path, max_compression_ratio=2))

    def test_zip_too_many_members(self):
        path = write_zip(self.tmp / "a.zip", [(f"f{i}.gbr", b"x") for i in range(4)])
        self.assertIn("zip_too_many_members", self.check(path, max_members=3))

    def test_zip_invalid(self):
        path = self.tmp / "a.zip"
        path.write_bytes(b"not a zip")
        self.assertIn("zip_invalid", self.check(path))


class MetaTests(TmpCase):
    def test_meta_commit_bad(self):
        self.assertIn("meta_commit", self.board_problems(source_commit="abc123"))

    def test_meta_source_url_without_commit(self):
        self.assertIn("meta_url", self.board_problems(source_url=f"{REPO}/tree/main/gerbers"))

    def test_license_not_allowed(self):
        self.assertIn("license_not_allowed", self.board_problems(license="GPL-3.0-only"))

    def test_cc_by_needs_notice(self):
        self.assertIn("notice_missing", self.board_problems(license="CC-BY-4.0"))

    def test_notice_share_alike(self):
        notice = f"License: CC-BY-SA-4.0\nSource commit {COMMIT}\n"
        self.assertIn("notice_share_alike", self.board_problems(license="CC-BY-SA-4.0", notice=notice))

    def test_board_zip_sha_mismatch(self):
        self.assertIn("board_zip_sha_mismatch", self.board_problems(board_zip_sha256="0" * 64))

    def test_files_missing_member(self):
        corpus = make_corpus(self.tmp)
        meta_path = corpus / "boards" / BOARD_ID / "meta.toml"
        meta = tomllib.loads(meta_path.read_text())
        meta["files"] = meta["files"][1:]
        meta["upstream_sha256"] = cr.upstream_listing_sha256(meta["files"])
        meta_path.write_text(toml_dumps(meta))
        _, problems = cr.verify_corpus(corpus, [BOARD_ID])
        self.assertIn("files_missing_member", codes(problems))

    def test_meta_unknown_key(self):
        self.assertIn("meta_unknown_key", self.board_problems(colour="green"))

    def test_meta_missing_key(self):
        self.assertIn("meta_missing_key", self.board_problems(attribution=None))

    def test_meta_id_prefix(self):
        self.assertIn("meta_id_prefix", self.board_problems(eda="eagle", category="eagle"))

    def test_meta_eda_not_in_category(self):
        self.assertIn("meta_eda", self.board_problems(category="altium"))


class ProvenanceTests(TmpCase):
    def test_upstream_zip_with_modifications(self):
        meta = {"packaging": "upstream-zip", "upstream_sha256": "a" * 64, "board_zip_sha256": "a" * 64, "files": [],
                "modifications": [{"member": "x", "kind": "redaction", "description": "d",
                                   "upstream_sha256": "b" * 64, "sha256": "c" * 64}]}
        self.assertIn("provenance_modified_upstream_zip", codes(cr.check_provenance(meta, "b")))

    def test_repacked_listing_sha_mismatch(self):
        self.assertIn("provenance_upstream_sha", self.board_problems(upstream_sha256="f" * 64))

    def test_redaction_record_ok(self):
        corpus = make_corpus(self.tmp)
        meta_path = corpus / "boards" / BOARD_ID / "meta.toml"
        meta = tomllib.loads(meta_path.read_text())
        f = meta["files"][0]
        f["upstream_sha256"] = "e" * 64
        meta["upstream_sha256"] = cr.upstream_listing_sha256(meta["files"])
        meta["modifications"] = [{"member": f["member"], "kind": "redaction", "description": "G04 comment path",
                                  "upstream_sha256": "e" * 64, "sha256": f["sha256"]}]
        meta_path.write_text(toml_dumps(meta))
        _, problems = cr.verify_corpus(corpus, [BOARD_ID])
        self.assertEqual(problems, [])

    def test_redaction_record_sha_mismatch(self):
        corpus = make_corpus(self.tmp)
        meta_path = corpus / "boards" / BOARD_ID / "meta.toml"
        meta = tomllib.loads(meta_path.read_text())
        f = meta["files"][0]
        f["upstream_sha256"] = "e" * 64
        meta["upstream_sha256"] = cr.upstream_listing_sha256(meta["files"])
        meta["modifications"] = [{"member": f["member"], "kind": "redaction", "description": "G04 comment path",
                                  "upstream_sha256": "e" * 64, "sha256": "d" * 64}]
        meta_path.write_text(toml_dumps(meta))
        _, problems = cr.verify_corpus(corpus, [BOARD_ID])
        self.assertIn("provenance_modification", codes(problems))


class TruthTests(TmpCase):
    def truth_with(self, **fact0) -> dict:
        t = default_truth()
        t["facts"][0] = dict(t["facts"][0], **fact0)
        return t

    def test_truth_missing_source(self):
        t = default_truth()
        del t["facts"][0]["source"]
        self.assertIn("truth_missing_source", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)))

    def test_truth_source_cites_copperlens(self):
        t = self.truth_with(source="copied from CopperLens inspect output")
        self.assertIn("truth_source_cites_copperlens", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)))

    def test_truth_board_mismatch(self):
        self.assertIn("truth_board", codes(cr.check_truth(default_truth("kicad-other"), BOARD_ID, POLICY, VOCAB)))

    def test_truth_too_few_facts(self):
        t = default_truth()
        t["facts"] = t["facts"][:2]
        self.assertIn("truth_too_few_facts", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)))

    def test_truth_schema_must_be_2(self):
        t = default_truth()
        t["schema_version"] = 1
        self.assertIn("truth_schema", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)))

    def test_truth_legacy_keys_rejected(self):
        t = self.truth_with(command="inspect", path="data.board.copper_layer_count", op="eq", xfail="known gap")
        t["expected_status"] = "ok"
        t["unrecognized_ok"] = []
        details = {p.detail for p in cr.check_truth(t, BOARD_ID, POLICY, VOCAB) if p.code == "truth_unknown_key"}
        self.assertEqual(details, {"expected_status", "unrecognized_ok", "facts[0]: command", "facts[0]: op",
                                   "facts[0]: path", "facts[0]: xfail"})

    def test_truth_unknown_fact(self):
        t = self.truth_with(name="files")
        self.assertIn("truth_unknown_fact", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)))

    def test_truth_exact_float_rejected(self):
        t = self.truth_with(expect=1.5)
        self.assertIn("truth_bad_expect", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)))

    def test_truth_exact_list_rejected(self):
        t = self.truth_with(expect=[1, 2])
        self.assertIn("truth_bad_expect", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)))

    def test_truth_tolerance_needs_number(self):
        t = self.truth_with(expect="2", abs_tol=1)
        self.assertIn("truth_bad_expect", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)))

    def test_truth_negative_tolerance(self):
        t = self.truth_with(rel_tol=-0.1)
        self.assertIn("truth_bad_expect", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)))

    def test_truth_valid_kinds_ok(self):
        vocab = dict(VOCAB, outline_width={"unit": "nm", "description": "d"},
                     outline_height={"unit": "nm", "description": "d"})
        t = default_truth()
        t["facts"] = [
            {"name": "copper_layer_count", "expect": 2, "source": "x"},
            {"name": "total_hits", "expect": 3, "abs_tol": 1, "source": "x"},
            {"name": "outline_width", "expect": 21300000, "source": "x"},
            {"name": "outline_height", "expect": 21.3e6, "rel_tol": 0.01, "source": "x"},
        ]
        self.assertEqual(cr.check_truth(t, BOARD_ID, POLICY, vocab), [])

    def test_truth_duplicate_name(self):
        t = default_truth()
        t["facts"][1]["name"] = "copper_layer_count"
        self.assertIn("truth_bad_name", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)))

    def test_truth_bad_name_pattern(self):
        for name in ("Copper-Layers", "copper_layer_count\n"):
            t = self.truth_with(name=name)
            self.assertIn("truth_bad_name", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)), msg=name)

    def test_truth_missing_expect(self):
        t = default_truth()
        del t["facts"][0]["expect"]
        self.assertIn("truth_missing_key", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)))

    def test_truth_exact_str_bool_rejected(self):
        for expect in ("2", True):
            t = self.truth_with(expect=expect)
            self.assertIn("truth_bad_expect", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)), msg=expect)

    def test_truth_bool_tolerance_rejected(self):
        for tol in ({"abs_tol": True}, {"rel_tol": False}):
            t = self.truth_with(**tol)
            self.assertIn("truth_bad_expect", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)), msg=tol)

    def test_truth_tolerance_bool_expect_rejected(self):
        t = self.truth_with(expect=True, abs_tol=1)
        self.assertIn("truth_bad_expect", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)))

    def test_truth_nan_inf_rejected(self):
        nan, inf = float("nan"), float("inf")
        for kw in ({"rel_tol": inf}, {"abs_tol": nan}, {"expect": nan, "abs_tol": 1}, {"expect": inf, "rel_tol": 0.1}):
            t = self.truth_with(**kw)
            self.assertIn("truth_bad_expect", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)), msg=kw)

    def test_truth_unit_count_needs_integer(self):
        t = self.truth_with(expect=2.5, abs_tol=1)
        self.assertIn("truth_bad_expect", codes(cr.check_truth(t, BOARD_ID, POLICY, VOCAB)))


class ManifestTests(TmpCase):
    def test_board_not_in_manifest(self):
        corpus = make_corpus(self.tmp, manifest_boards=[])
        _, problems = cr.verify_corpus(corpus, None)
        self.assertIn("board_not_in_manifest", codes(problems))

    def test_manifest_entry_without_dir(self):
        extra = {"id": "eagle-missing-board", "eda": "eagle", "category": "eagle", "path": "boards/eagle-missing-board"}
        corpus = make_corpus(self.tmp, manifest_boards=[
            {"id": BOARD_ID, "eda": "kicad", "category": "kicad", "path": f"boards/{BOARD_ID}"}, extra])
        _, problems = cr.verify_corpus(corpus, None)
        self.assertIn("board_missing", codes(problems))

    def test_empty_boards_coverage(self):
        corpus = self.tmp / "c"
        (corpus / "boards").mkdir(parents=True)
        (corpus / "manifest.toml").write_text(MANIFEST_HEAD)
        n, problems = cr.verify_corpus(corpus, None)
        self.assertEqual(n, 0)
        self.assertEqual(codes(problems), {"coverage_category", "coverage_total"})

    def test_missing_boards_dir_is_empty(self):
        corpus = self.tmp / "c"
        corpus.mkdir()
        (corpus / "manifest.toml").write_text(MANIFEST_HEAD)
        n, problems = cr.verify_corpus(corpus, None)
        self.assertEqual(n, 0)
        self.assertEqual(sorted(p.code for p in problems), ["coverage_category"] * 4 + ["coverage_total"])

    def test_manifest_board_missing_eda(self):
        m = tomllib.loads(MANIFEST_HEAD)
        m["boards"] = [{"id": BOARD_ID, "category": "kicad", "path": f"boards/{BOARD_ID}"}]
        self.assertIn("manifest_board_missing_key", codes(cr.check_manifest(m)))

    def test_manifest_board_eda_not_in_category(self):
        m = tomllib.loads(MANIFEST_HEAD)
        m["boards"] = [{"id": "eagle-x-board", "eda": "eagle", "category": "kicad", "path": "boards/eagle-x-board"}]
        self.assertIn("manifest_board_eda", codes(cr.check_manifest(m)))

    def test_manifest_eda_mismatch(self):
        corpus = make_corpus(self.tmp, manifest_boards=[
            {"id": BOARD_ID, "eda": "kicad", "category": "kicad", "path": f"boards/{BOARD_ID}"}])
        text = (corpus / "manifest.toml").read_text().replace('eda = "kicad"\ncategory', 'eda = "eagle"\ncategory')
        (corpus / "manifest.toml").write_text(text)
        _, problems = cr.verify_corpus(corpus, None)
        self.assertIn("manifest_eda_mismatch", codes(problems))

    def test_missing_manifest_exit_two(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cr.main(["verify", "--corpus", str(self.tmp)])
        self.assertEqual(rc, 2)

    def test_manifest_missing_facts(self):
        m = tomllib.loads(MANIFEST_HEAD)
        del m["facts"]
        self.assertIn("manifest_missing_key", codes(cr.check_policy(m)))

    def test_manifest_facts_bad_entry(self):
        for bad in ({"description": "d"}, {"unit": "count", "description": "d", "extra": "x"},
                    {"unit": "count", "description": "  "}, {"unit": "text", "description": "d"}, 1):
            m = tomllib.loads(MANIFEST_HEAD)
            m["facts"]["copper_layer_count"] = bad
            self.assertIn("manifest_facts", codes(cr.check_policy(m)), msg=bad)
        for name in ("Bad-Name", "file_count\n"):
            m = tomllib.loads(MANIFEST_HEAD)
            m["facts"][name] = {"unit": "count", "description": "d"}
            self.assertIn("manifest_facts", codes(cr.check_policy(m)), msg=name)

    def test_manifest_facts_not_table(self):
        m = tomllib.loads(MANIFEST_HEAD)
        m["facts"] = 1
        self.assertIn("manifest_type", codes(cr.check_policy(m)))

    def test_manifest_pii_and_keywords_scanned(self):
        corpus = make_corpus(self.tmp)
        text = (corpus / "manifest.toml").read_text().replace(
            'description = "Number of file members in board.zip."',
            f'description = "Confidential count, ask {EMAIL}"')
        (corpus / "manifest.toml").write_text(text)
        _, problems = cr.verify_corpus(corpus, [BOARD_ID])
        self.assertEqual({(p.scope, p.code) for p in problems},
                         {("manifest", "pii_email"), ("manifest", "forbidden_keyword")})

    def test_manifest_run_not_required(self):
        self.assertEqual(cr.check_policy(tomllib.loads(MANIFEST_HEAD)), [])

    def test_manifest_board_audit_profile_rejected(self):
        m = tomllib.loads(MANIFEST_HEAD)
        m["boards"] = [{"id": BOARD_ID, "eda": "kicad", "category": "kicad", "path": f"boards/{BOARD_ID}",
                        "audit_profile": "jlcpcb"}]
        self.assertIn("manifest_board_unknown_key", codes(cr.check_manifest(m)))


class PackTests(TmpCase):
    def make_src(self) -> Path:
        src = self.tmp / "src"
        (src / "sub").mkdir(parents=True)
        (src / "b.gbr").write_bytes(b"B")
        (src / "a.gbr").write_bytes(b"A")
        (src / "sub" / "c.drl").write_bytes(b"C")
        return src

    def test_pack_deterministic(self):
        src = self.make_src()
        cr.deterministic_zip(src, self.tmp / "1.zip")
        cr.deterministic_zip(src, self.tmp / "2.zip")
        self.assertEqual((self.tmp / "1.zip").read_bytes(), (self.tmp / "2.zip").read_bytes())

    def test_pack_sorted_and_timestamps(self):
        src = self.make_src()
        cr.deterministic_zip(src, self.tmp / "1.zip")
        with zipfile.ZipFile(self.tmp / "1.zip") as zf:
            infos = zf.infolist()
        self.assertEqual([i.filename for i in infos], ["a.gbr", "b.gbr", "sub/c.drl"])
        for i in infos:
            self.assertEqual(i.date_time, (1980, 1, 1, 0, 0, 0))
            self.assertEqual(i.compress_type, zipfile.ZIP_DEFLATED)
            self.assertEqual(i.external_attr >> 16, 0o100644)
            self.assertEqual(i.create_system, 3)

    def test_pack_refuses_existing_out(self):
        src = self.make_src()
        out = self.tmp / "out.zip"
        out.write_bytes(b"old")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cr.main(["pack", "--src", str(src), "--out", str(out)])
        self.assertEqual(rc, 2)
        self.assertEqual(out.read_bytes(), b"old")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cr.main(["pack", "--src", str(src), "--out", str(out), "--force"]), 0)

    def test_pack_missing_src(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cr.main(["pack", "--src", str(self.tmp / "nope"), "--out", str(self.tmp / "x.zip")])
        self.assertEqual(rc, 2)

    def test_pack_rejects_symlink(self):
        src = self.make_src()
        os.symlink(src / "a.gbr", src / "link.gbr")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cr.main(["pack", "--src", str(src), "--out", str(self.tmp / "x.zip")])
        self.assertEqual(rc, 2)


class CliTests(TmpCase):
    def test_cli_relative_corpus_json(self):
        corpus = make_corpus(self.tmp)
        old = os.getcwd()
        os.chdir(corpus.parent)
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = cr.main(["verify", "--corpus", corpus.name, "--boards", BOARD_ID, "--json"])
        finally:
            os.chdir(old)
        self.assertEqual(rc, 0)
        doc = json.loads(out.getvalue())
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["boards"], 1)

    def test_cli_only_verify_and_pack(self):
        for argv in (["run"], ["diff", "a", "b"]):
            with self.assertRaises(SystemExit) as cm, contextlib.redirect_stderr(io.StringIO()):
                cr.main(argv)
            self.assertEqual(cm.exception.code, 2, msg=argv)


if __name__ == "__main__":
    unittest.main()

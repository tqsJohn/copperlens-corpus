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


# ---------------------------------------------------------------- version pairs

PAIR_ID = "kicad-test-pair"
OLD_COMMIT = "1" * 40
NEW_COMMIT = "2" * 40
PAIR_FACTS = """
[pair_facts.drill_hits_unchanged]
unit = "count"
description = "Hits present in both versions."

[pair_facts.drill_hits_removed]
unit = "count"
description = "Hits of the old version only."

[pair_facts.copper_xor_area_top]
unit = "um2"
description = "Area covered by exactly one of the two top copper images."

[pair_facts.outline_width_delta]
unit = "nm"
description = "New outline width minus old outline width."
"""
PAIR_VOCAB = tomllib.loads(PAIR_FACTS)["pair_facts"]
PAIR_ENTRY = {"id": PAIR_ID, "eda": "kicad", "path": f"pairs/{PAIR_ID}"}


def default_pair_truth() -> dict:
    return {
        "schema_version": 1,
        "pair": PAIR_ID,
        "facts": [
            {"name": "drill_hits_unchanged", "expect": 3, "source": "coordinate lines of both test.drl files"},
            {"name": "drill_hits_removed", "expect": 0, "source": "coordinate lines of both test.drl files"},
            {"name": "copper_xor_area_top", "expect": 1234.5, "rel_tol": 0.001, "source": "one-off script"},
            {"name": "outline_width_delta", "expect": -500, "abs_tol": 10, "source": "one-off script"},
        ],
    }


def pair_toml_dumps(meta: dict) -> str:
    """toml_dumps plus the [old] / [new] tables with their nested arrays of tables."""
    text = toml_dumps({k: v for k, v in meta.items() if not isinstance(v, dict)})
    for side, table in meta.items():
        if isinstance(table, dict):
            text += f"\n[{side}]\n" + toml_dumps(table).replace("[[", f"[[{side}.")
    return text


def make_pair(corpus: Path, *, license: str = "MIT", notice: str | None = None, truth: dict | None = None,
              old_members: dict | None = None, new_members: dict | None = None, old: dict | None = None,
              new: dict | None = None, entry: dict | None = None, **meta_overrides) -> Path:
    """Add one valid version pair to a corpus; overrides with value None delete the key."""
    pair = corpus / "pairs" / PAIR_ID
    pair.mkdir(parents=True)
    meta = {
        "schema_version": 1,
        "id": PAIR_ID,
        "title": "Test pair",
        "eda": "kicad",
        "source_repo": REPO,
        "license": license,
        "license_evidence": "LICENSE at both pinned commits",
        "attribution": "Example Project",
        "retrieved": "2026-12-22",
    }
    new_default = {**DEFAULT_MEMBERS, "test-F_Cu.gbr": DEFAULT_MEMBERS["test-F_Cu.gbr"].replace(b"X1000000", b"X2000000")}
    sides = (("old", OLD_COMMIT, old_members or DEFAULT_MEMBERS, old), ("new", NEW_COMMIT, new_members or new_default, new))
    for side, commit, members, overrides in sides:
        stage = corpus.parent / f"stage-{side}"
        stage.mkdir()
        for name, data in members.items():
            (stage / name).write_bytes(data)
        listing = cr.deterministic_zip(stage, pair / f"{side}.zip")
        files = [{"member": m, "sha256": s, "upstream_path": f"gerbers/{m}", "upstream_sha256": s} for m, s in listing]
        table = {
            "eda_version": "9.0.0",
            "eda_version_source": "test-F_Cu.gbr: synthetic",
            "source_commit": commit,
            "source_url": f"{REPO}/tree/{commit}/gerbers",
            "license_url": f"{REPO}/blob/{commit}/LICENSE",
            "packaging": "repacked",
            "upstream_sha256": cr.upstream_listing_sha256(files),
            "zip_sha256": cr.sha256_file(pair / f"{side}.zip"),
            "files": files,
            **(overrides or {}),
        }
        meta[side] = {k: v for k, v in table.items() if v is not None}
    meta = {k: v for k, v in {**meta, **meta_overrides}.items() if v is not None}
    (pair / "meta.toml").write_text(pair_toml_dumps(meta))
    (pair / "truth.toml").write_text(toml_dumps(truth or default_pair_truth()))
    (pair / "LICENSE").write_text("Permission is hereby granted, free of charge.\n")
    if notice is not None:
        (pair / "NOTICE").write_text(notice)
    manifest = corpus / "manifest.toml"
    lines = "".join(f"{k} = {toml_value(v)}\n" for k, v in (entry or PAIR_ENTRY).items())
    manifest.write_text(manifest.read_text() + PAIR_FACTS + f"\n[[pairs]]\n{lines}")
    return pair


class PairCase(TmpCase):
    def setUp(self) -> None:
        super().setUp()
        self.corpus = make_corpus(self.tmp)
        self.pair = self.corpus / "pairs" / PAIR_ID

    def found(self, **kwargs) -> set[tuple[str, str]]:
        """{(scope, code)} of verify_pairs for a pair made with kwargs."""
        make_pair(self.corpus, **kwargs)
        return self.recheck()

    def recheck(self) -> set[tuple[str, str]]:
        return {(p.scope, p.code) for p in cr.verify_pairs(self.corpus)[1]}

    def replace_in_manifest(self, old: str, new: str) -> None:
        path = self.corpus / "manifest.toml"
        text = path.read_text()
        self.assertIn(old, text)
        path.write_text(text.replace(old, new))

    def run_verify(self, *args: str) -> tuple[int, str]:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = cr.main(["verify", "--corpus", str(self.corpus), *args])
        return rc, out.getvalue()


class PairLayoutTests(PairCase):
    def test_valid_pair_ok(self):
        make_pair(self.corpus)
        self.assertEqual(cr.verify_pairs(self.corpus), (1, []))
        self.assertEqual(cr.check_manifest(cr.load_manifest(self.corpus)), [])

    def test_manifest_without_pairs(self):
        self.assertEqual(cr.verify_pairs(self.corpus), (0, []))
        self.assertNotIn("pairs:", self.run_verify()[1])

    def test_pair_not_in_manifest(self):
        make_pair(self.corpus)
        (self.corpus / "pairs" / "kicad-other-pair").mkdir()
        self.assertIn(("kicad-other-pair", "pair_not_in_manifest"), self.recheck())

    def test_pair_missing(self):
        self.replace_in_manifest("[[boards]]", f'[[pairs]]\nid = "{PAIR_ID}"\n\n[[boards]]')
        self.assertEqual(self.recheck(), {(PAIR_ID, "pair_missing")})

    def test_stray_file_in_pairs_root(self):
        make_pair(self.corpus)
        (self.corpus / "pairs" / "stray.txt").write_text("x")
        self.assertEqual(self.recheck(), {("pairs", "pair_unexpected_file")})

    def test_pair_unexpected_file(self):
        make_pair(self.corpus)
        (self.pair / "board.zip").write_bytes(b"")
        self.assertEqual(self.recheck(), {(PAIR_ID, "pair_unexpected_file")})

    def test_pair_missing_zip(self):
        make_pair(self.corpus)
        (self.pair / "new.zip").unlink()
        self.assertEqual(self.recheck(), {(PAIR_ID, "pair_missing_file")})

    def test_pair_symlink(self):
        make_pair(self.corpus)
        (self.pair / "NOTICE").symlink_to(self.pair / "LICENSE")
        self.assertEqual(self.recheck(), {(PAIR_ID, "pair_symlink")})

    def test_identical_zips(self):
        self.assertEqual(self.found(new_members=DEFAULT_MEMBERS), {(PAIR_ID, "pair_identical_zips")})

    def test_pairs_root_not_a_directory(self):
        make_pair(self.corpus)
        root = self.corpus / "pairs"
        real = root.rename(self.tmp / "elsewhere")
        for label, create in (("symlink", lambda: root.symlink_to(real)),
                              ("dangling symlink", lambda: root.symlink_to(self.tmp / "nowhere")),
                              ("file", lambda: root.write_text("x"))):
            with self.subTest(label):
                create()
                self.assertEqual(self.recheck(), {("pairs", "pairs_not_a_directory")})
                root.unlink()


class PairMetaTests(PairCase):
    def test_side_missing_key(self):
        self.assertEqual(self.found(old={"source_url": None}), {(f"{PAIR_ID}/old", "meta_missing_key")})

    def test_side_unknown_key(self):
        self.assertEqual(self.found(new={"colour": "x"}), {(f"{PAIR_ID}/new", "meta_unknown_key")})

    def test_missing_side(self):
        make_pair(self.corpus)
        text = (self.pair / "meta.toml").read_text()
        (self.pair / "meta.toml").write_text(text[:text.index("\n[new]\n")])
        self.assertEqual(self.recheck(), {(PAIR_ID, "meta_missing_key")})

    def test_side_not_a_table(self):
        make_pair(self.corpus)
        meta = tomllib.loads((self.pair / "meta.toml").read_text())
        meta["new"] = "x"
        (self.pair / "meta.toml").write_text(pair_toml_dumps(meta))
        self.assertEqual(self.recheck(), {(PAIR_ID, "meta_type")})

    def test_side_commit_bad(self):
        self.assertIn((f"{PAIR_ID}/old", "meta_commit"), self.found(old={"source_commit": "abc"}))

    def test_side_url_without_commit(self):
        self.assertEqual(self.found(new={"source_url": f"{REPO}/tree/main/gerbers"}), {(f"{PAIR_ID}/new", "meta_url")})

    def test_id_differs_from_directory(self):
        self.assertEqual(self.found(id="kicad-other-pair"), {(PAIR_ID, "meta_id")})

    def test_license_not_allowed(self):
        self.assertEqual(self.found(license="GPL-3.0-only"), {(PAIR_ID, "license_not_allowed")})

    def test_zip_sha_mismatch(self):
        self.assertEqual(self.found(new={"zip_sha256": "0" * 64}), {(f"{PAIR_ID}/new", "zip_sha_mismatch")})

    def test_files_missing_member(self):
        self.assertIn((f"{PAIR_ID}/old", "files_missing_member"), self.found(old={"files": []}))

    def test_pii_in_old_member(self):
        members = {**DEFAULT_MEMBERS, "note.gbr": f"G04 {EMAIL}*\n".encode()}
        self.assertEqual(self.found(old_members=members), {(f"{PAIR_ID}/old", "pii_email")})

    def test_pii_in_truth(self):
        truth = default_pair_truth()
        truth["facts"][0]["source"] = f"asked {EMAIL}"
        self.assertEqual(self.found(truth=truth), {(PAIR_ID, "pii_email")})

    def test_notice_missing(self):
        self.assertEqual(self.found(license="CC-BY-4.0"),
                         {(f"{PAIR_ID}/old", "notice_missing"), (f"{PAIR_ID}/new", "notice_missing")})

    def test_notice_must_name_both_commits(self):
        notice = f"Test pair\nLicense: CC-BY-4.0\nOld: {OLD_COMMIT}\n"
        self.assertEqual(self.found(license="CC-BY-4.0", notice=notice), {(f"{PAIR_ID}/new", "notice_incomplete")})
        (self.pair / "NOTICE").write_text(notice + f"New: {NEW_COMMIT}\n")
        self.assertEqual(self.recheck(), set())


class PairProvenanceTests(PairCase):
    def edited(self, side: str, edit) -> list[tuple[str, str, str]]:
        """[(scope, code, detail)] of verify_pairs after edit(meta[side])."""
        make_pair(self.corpus)
        path = self.pair / "meta.toml"
        meta = tomllib.loads(path.read_text())
        edit(meta[side])
        path.write_text(pair_toml_dumps(meta))
        return [(p.scope, p.code, p.detail) for p in cr.verify_pairs(self.corpus)[1]]

    @staticmethod
    def to_upstream_zip(table: dict) -> None:
        table["packaging"] = "upstream-zip"
        table["upstream_sha256"] = table["zip_sha256"]
        for f in table["files"]:
            f["upstream_path"] = f"gerbers/board.zip!/{f['member']}"

    def test_upstream_zip_side_ok(self):
        self.assertEqual(self.edited("old", self.to_upstream_zip), [])

    def test_upstream_zip_side_sha_mismatch(self):
        def edit(table: dict) -> None:
            self.to_upstream_zip(table)
            table["upstream_sha256"] = "f" * 64
        self.assertEqual(self.edited("old", edit), [
            (f"{PAIR_ID}/old", "provenance_upstream_sha", "upstream-zip: upstream_sha256 must equal zip_sha256")])

    def test_repacked_side_listing_sha_mismatch(self):
        self.assertEqual(self.edited("new", lambda table: table.update(upstream_sha256="f" * 64)), [
            (f"{PAIR_ID}/new", "provenance_upstream_sha", "repacked: upstream_sha256 != listing sha256 of files")])

    def test_unrecorded_change(self):
        def edit(table: dict) -> None:
            table["files"][0]["upstream_sha256"] = "e" * 64
            table["upstream_sha256"] = cr.upstream_listing_sha256(table["files"])
        self.assertEqual(self.edited("new", edit), [
            (f"{PAIR_ID}/new", "provenance_file_sha", "test-B_Cu.gbr: changed without a modification record")])

    def test_board_message_names_board_key(self):
        meta = {"packaging": "upstream-zip", "upstream_sha256": "a" * 64, "board_zip_sha256": "b" * 64}
        self.assertEqual([p.detail for p in cr.check_provenance(meta, BOARD_ID)],
                         ["upstream-zip: upstream_sha256 must equal board_zip_sha256"])


class PairTruthTests(PairCase):
    def test_board_fact_in_pair_truth(self):
        truth = default_pair_truth()
        truth["facts"][0]["name"] = "total_hits"
        self.assertEqual(self.found(truth=truth), {(PAIR_ID, "truth_unknown_fact")})

    def test_pair_fact_in_board_truth(self):
        truth = default_truth()
        truth["facts"][0]["name"] = "drill_hits_removed"
        self.assertEqual(codes(cr.check_truth(truth, BOARD_ID, POLICY, VOCAB)), {"truth_unknown_fact"})

    def test_truth_pair_mismatch(self):
        self.assertEqual(self.found(truth={**default_pair_truth(), "pair": "kicad-other-pair"}), {(PAIR_ID, "truth_pair")})

    def test_truth_schema_must_be_1(self):
        self.assertEqual(self.found(truth={**default_pair_truth(), "schema_version": 2}), {(PAIR_ID, "truth_schema")})

    def test_zero_and_negative_expect_ok(self):
        self.assertEqual(cr.check_truth(default_pair_truth(), PAIR_ID, POLICY, PAIR_VOCAB, "pair"), [])


class PairManifestTests(PairCase):
    def test_unit_um2_accepted_in_facts(self):
        text = MANIFEST_HEAD + '\n[facts.copper_area_top]\nunit = "um2"\ndescription = "Area."\n'
        self.assertEqual(cr.check_policy(tomllib.loads(text)), [])

    def test_bad_pair_facts_entry(self):
        text = MANIFEST_HEAD + '\n[pair_facts.x]\nunit = "mm"\ndescription = "Bad unit."\n'
        problems = cr.check_policy(tomllib.loads(text))
        self.assertEqual([(p.code, p.detail.split(":")[0]) for p in problems], [("manifest_facts", "pair_facts.x")])

    def test_bad_pair_facts_table(self):
        good = {"unit": "count", "description": "d"}
        for facts, code, detail in ((1, "manifest_type", "[pair_facts] must be a table of fact tables"),
                                    ({"Bad-Name": good}, "manifest_facts", "pair_facts.Bad-Name: name must match [a-z0-9_]+"),
                                    ({"x\n": good}, "manifest_facts", "pair_facts.x\n: name must match [a-z0-9_]+")):
            with self.subTest(facts=facts):
                manifest = {**tomllib.loads(MANIFEST_HEAD), "pair_facts": facts}
                self.assertEqual([(p.code, p.detail) for p in cr.check_policy(manifest)], [(code, detail)])

    def test_bad_pair_entry(self):
        for change, code in (({"eda": None}, "manifest_pair_missing_key"),
                             ({"eda": 1}, "manifest_type"),
                             ({"id": "kicad-Bad", "path": "pairs/kicad-Bad"}, "manifest_pair_id"),
                             ({"eda": "eagle"}, "manifest_pair_id_prefix"),
                             ({"path": f"boards/{PAIR_ID}"}, "manifest_pair_path")):
            with self.subTest(change=change):
                entry = {k: v for k, v in {**PAIR_ENTRY, **change}.items() if v is not None}
                problems = cr.check_manifest({**tomllib.loads(MANIFEST_HEAD), "pairs": [entry]})
                self.assertEqual([(p.scope, p.code) for p in problems], [("manifest", code)])
                self.assertTrue(problems[0].detail.startswith("pairs[0]"), problems[0].detail)

    def test_unusable_policy_reported_by_verify_pairs(self):
        self.replace_in_manifest("min_truth_facts = 3\n", "")
        n, problems = cr.verify_pairs(self.corpus)
        self.assertEqual((n, [(p.code, p.detail) for p in problems]),
                         (0, [("manifest_missing_key", "policy.min_truth_facts")]))

    def test_keyword_in_pair_facts_description(self):
        make_pair(self.corpus)
        self.replace_in_manifest("Hits present in both versions.", "Confidential hits.")
        _, problems = cr.verify_corpus(self.corpus, [BOARD_ID])
        self.assertEqual([(p.scope, p.code) for p in problems], [("manifest", "forbidden_keyword")])

    def test_duplicate_id_across_boards_and_pairs(self):
        make_pair(self.corpus)
        self.replace_in_manifest(f'id = "{PAIR_ID}"', f'id = "{BOARD_ID}"')
        self.assertIn("manifest_pair_id", codes(cr.check_manifest(cr.load_manifest(self.corpus))))

    def test_pair_entry_unknown_key(self):
        make_pair(self.corpus, entry={**PAIR_ENTRY, "category": "kicad"})
        self.assertEqual(codes(cr.check_manifest(cr.load_manifest(self.corpus))), {"manifest_pair_unknown_key"})

    def test_pairs_not_an_array(self):
        path = self.corpus / "manifest.toml"
        path.write_text("pairs = 1\n" + path.read_text())
        self.assertEqual(cr.verify_pairs(self.corpus), (0, []))
        _, problems = cr.verify_corpus(self.corpus, [BOARD_ID])
        self.assertEqual([(p.code, p.detail) for p in problems], [("manifest_type", "[[pairs]] must be an array of tables")])

    def test_manifest_eda_mismatch(self):
        self.assertEqual(self.found(entry={**PAIR_ENTRY, "eda": "eagle"}), {(PAIR_ID, "manifest_eda_mismatch")})

    def test_pair_does_not_count_towards_coverage(self):
        make_pair(self.corpus)
        _, problems = cr.verify_corpus(self.corpus, None)
        self.assertEqual([p.detail for p in problems if p.code == "coverage_total"], ["1 < 12"])


class PairCliTests(PairCase):
    def setUp(self) -> None:
        super().setUp()
        self.replace_in_manifest("min_boards_per_category = 3", "min_boards_per_category = 0")
        self.replace_in_manifest("min_boards_total = 12", "min_boards_total = 1")
        make_pair(self.corpus)

    def test_cli_text(self):
        self.assertEqual(self.run_verify(), (0, "pairs: 1 checked\nverify: 1 boards, 0 problems\n"))

    def test_cli_json(self):
        rc, out = self.run_verify("--json")
        self.assertEqual((rc, json.loads(out)), (0, {"ok": True, "boards": 1, "pairs": 1, "problems": []}))

    def test_cli_pair_problem_fails(self):
        (self.pair / "LICENSE").write_text("")
        rc, out = self.run_verify()
        self.assertEqual(rc, 1)
        self.assertIn(f"FAIL {PAIR_ID} license_empty: LICENSE is empty\n", out)

    def test_cli_unusable_policy_reported_once(self):
        self.replace_in_manifest("min_truth_facts = 3\n", "")
        self.assertEqual(self.run_verify(), (1, "FAIL manifest manifest_missing_key: policy.min_truth_facts\n"
                                                "verify: 0 boards, 1 problems\n"))

    def test_cli_boards_skips_pairs(self):
        (self.pair / "LICENSE").write_text("")
        self.assertEqual(self.run_verify("--boards", BOARD_ID), (0, "verify: 1 boards, 0 problems\n"))


if __name__ == "__main__":
    unittest.main()

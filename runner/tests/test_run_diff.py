"""Unit tests for corpus_runner run (L1/L2) and diff (L3), using a fake copperlens."""
from __future__ import annotations

import contextlib
import copy
import io
import json
import math
import os
import re
import sys
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import corpus_runner as cr  # noqa: E402

BOARD_ID = "kicad-fake-board"

FAKE_BODY = r'''
import hashlib, json, sys, time
MODE = open(__file__ + ".mode").read().strip()
args = sys.argv[1:]
if args == ["--version"]:
    print("copperlens 0.0.0-fake")
    sys.exit(0)
cmd = args[0]
if MODE == "panic":
    sys.stderr.write("thread 'main' panicked at fake\n")
    sys.exit(101)
if MODE == "hang":
    time.sleep(60)
if cmd == "inspect":
    fmt = None if MODE == "garbage" else "gerber"
    data = {"files": [{"path": "board.zip!/a.gtl", "format": fmt}],
            "board": {"copper_layer_count": 2, "outline": {"width_nm": 1000000, "height_nm": 2000000},
                      "holes": {"total_hits": 3, "total_slots": 0}}}
    status = "blocked" if MODE == "blocked" else "ok"
elif cmd == "measure":
    data = {"layers": [{"path": "board.zip!/a.gtl",
                        "copper_area": {"area_mm2": {"value": 1.5, "bound_kind": "certified"}}}]}
    status = "ok"
elif cmd == "audit":
    data = {"checks": [{"check": "copper_spacing", "scope": "layer:board.zip!/a.gtl", "verdict": "fail"},
                       {"check": "copper_spacing", "scope": "board", "verdict": "pass"}]}
    status = "ok"
elif cmd == "render":
    out = args[args.index("--out") + 1]
    png = b"\x89PNG fake image bytes"
    if MODE != "noimg":
        with open(out, "wb") as f:
            f.write(png)
    sha = "0" * 64 if MODE == "badsha" else hashlib.sha256(png).hexdigest()
    if MODE in ("noimg", "nosha"):
        sha = None
    data = {"out": out, "width_px": 10, "height_px": 20, "sha256": sha}
    status = "ok"
else:
    sys.exit(2)
doc = {"ok": True, "status": status, "command": cmd, "version": "0.0.0-fake", "data": data, "diagnostics": []}
if MODE == "nondet":
    doc["nonce"] = time.time_ns()
print(json.dumps(doc))
'''


def make_fake_bin(tmp: Path, mode: str = "ok") -> Path:
    d = tmp / "fakebin"
    d.mkdir(exist_ok=True)
    path = d / "copperlens"
    path.write_text(f"#!{sys.executable}\n" + FAKE_BODY)
    path.chmod(0o755)
    Path(str(path) + ".mode").write_text(mode)
    return path


def default_facts() -> list[dict]:
    return [
        {"name": "copper_layer_count", "command": "inspect", "path": "data.board.copper_layer_count",
         "op": "eq", "expect": 2, "source": "fake"},
        {"name": "outline_width", "command": "inspect", "path": "data.board.outline.width_nm",
         "op": "approx", "expect": 1100000, "abs_tol": 500000, "source": "fake"},
        {"name": "total_hits", "command": "inspect", "path": "data.board.holes.total_hits",
         "op": "eq", "expect": 3, "source": "fake"},
    ]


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


def make_run_corpus(tmp: Path, facts: list[dict] | None = None, unrecognized_ok: list[str] | None = None,
                    expected_status: str = "ok") -> Path:
    corpus = tmp / "corpus"
    board = corpus / "boards" / BOARD_ID
    board.mkdir(parents=True)
    with zipfile.ZipFile(board / "board.zip", "w") as zf:
        zf.writestr("a.gtl", "G04 fake*\nM02*\n")
    lines = ["schema_version = 1", f'board = "{BOARD_ID}"', f'expected_status = "{expected_status}"']
    if unrecognized_ok is not None:
        lines.append(f"unrecognized_ok = {toml_value(unrecognized_ok)}")
    for fact in default_facts() if facts is None else facts:
        lines += ["", "[[facts]]"] + [f"{k} = {toml_value(v)}" for k, v in fact.items()]
    (board / "truth.toml").write_text("\n".join(lines) + "\n")
    (corpus / "manifest.toml").write_text(
        "schema_version = 1\n\n[run]\naudit_profile = \"jlcpcb\"\nrepeat = 2\nrender_dpi = 72\n"
        "drift_threshold = 0.15\ntimeout_s = 30\n\n[[boards]]\n"
        f'id = "{BOARD_ID}"\neda = "kicad"\ncategory = "kicad"\npath = "boards/{BOARD_ID}"\n'
    )
    return corpus


class RunCase(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def run_cli(self, *extra: str, mode: str = "ok", corpus: Path | None = None) -> tuple[int, dict | None, str]:
        fake = make_fake_bin(self.tmp, mode)
        corpus = corpus or make_run_corpus(self.tmp)
        out_dir = self.tmp / "out"
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cr.main(["run", "--bin", str(fake), "--corpus", str(corpus), "--out", str(out_dir), *extra])
        res = out_dir / "results.json"
        doc = json.loads(res.read_text()) if res.is_file() else None
        return rc, doc, out.getvalue() + err.getvalue()

    def failures(self, doc: dict, command: str) -> list[str]:
        return doc["boards"][BOARD_ID]["commands"][command]["l1_failures"]


class RunTests(RunCase):
    def test_run_ok_exit_zero_and_l1_pass(self):
        rc, doc, text = self.run_cli()
        self.assertEqual(rc, 0, text)
        board = doc["boards"][BOARD_ID]
        self.assertEqual(board["l1"], "pass")
        self.assertEqual(board["l2"], "pass")
        self.assertEqual(set(board["commands"]), set(cr.COMMANDS))
        self.assertEqual(doc["_meta"]["schema"], "corpus-results/1")
        self.assertEqual(doc["_meta"]["repeat"], 2)
        self.assertIn("run: 1 boards, L1 fail 0, L2 fail 0, xfail 0, xpass 0", text)

    def test_results_have_no_absolute_paths(self):
        _, _, _ = self.run_cli()
        text = (self.tmp / "out" / "results.json").read_text()
        self.assertNotIn(tempfile.gettempdir(), text)
        self.assertNotIn(str(Path.home()), text)
        doc = json.loads(text)
        argv = doc["boards"][BOARD_ID]["commands"]["render"]["argv"]
        self.assertEqual(argv[:3], ["copperlens", "render", f"boards/{BOARD_ID}/board.zip"])
        self.assertIn("render.png", argv)

    def test_raw_json_written(self):
        self.run_cli()
        raw = self.tmp / "out" / "raw" / BOARD_ID
        self.assertEqual(sorted(p.name for p in raw.iterdir()), sorted(f"{c}.json" for c in cr.COMMANDS))
        self.assertTrue(json.loads((raw / "inspect.json").read_text())["ok"])

    def test_metrics_extracted(self):
        _, doc, _ = self.run_cli()
        cmds = doc["boards"][BOARD_ID]["commands"]
        self.assertEqual(cmds["inspect"]["metrics"]["copper_layer_count"], 2)
        self.assertEqual(cmds["measure"]["metrics"]["copper_area_mm2_sum"], 1.5)
        self.assertEqual(cmds["audit"]["metrics"]["checks_fail"], 1)
        self.assertEqual(cmds["render"]["metrics"]["width_px"], 10)

    def test_l2_fact_fail_exit_one(self):
        facts = default_facts()
        facts[2]["expect"] = 4
        rc, doc, _ = self.run_cli(corpus=make_run_corpus(self.tmp, facts))
        self.assertEqual(rc, 1)
        self.assertEqual(doc["boards"][BOARD_ID]["l2"], "fail")
        self.assertEqual(doc["summary"]["l2_fail"], [BOARD_ID])

    def test_xfail_and_xpass_counted(self):
        facts = default_facts()
        facts[2]["expect"] = 4
        facts[2]["xfail"] = "known divergence"
        facts[0]["xfail"] = "expected to fail but passes"
        rc, doc, _ = self.run_cli(corpus=make_run_corpus(self.tmp, facts))
        self.assertEqual(rc, 0)
        self.assertEqual(doc["summary"]["xfail"], 1)
        self.assertEqual(doc["summary"]["xpass"], [f"{BOARD_ID}/copper_layer_count"])

    def test_nondeterministic_stdout(self):
        rc, doc, _ = self.run_cli(mode="nondet")
        self.assertEqual(rc, 1)
        self.assertIn("nondeterministic_stdout", self.failures(doc, "inspect"))

    def test_panic(self):
        rc, doc, _ = self.run_cli(mode="panic")
        self.assertEqual(rc, 1)
        self.assertIn("panic", self.failures(doc, "measure"))
        self.assertIn("thread 'main' panicked at fake", doc["boards"][BOARD_ID]["commands"]["measure"]["stderr_tail"])

    def test_image_sha_mismatch(self):
        rc, doc, _ = self.run_cli(mode="badsha")
        self.assertEqual(rc, 1)
        self.assertIn("image_sha_mismatch", self.failures(doc, "render"))
        self.assertEqual(self.failures(doc, "inspect"), [])

    def test_unrecognized_file(self):
        rc, doc, _ = self.run_cli(mode="garbage")
        self.assertEqual(rc, 1)
        self.assertIn("unrecognized_file", self.failures(doc, "inspect"))

    def test_unrecognized_ok_passes(self):
        corpus = make_run_corpus(self.tmp, unrecognized_ok=["board.zip!/a.gtl"])
        rc, doc, text = self.run_cli(mode="garbage", corpus=corpus)
        self.assertEqual(rc, 0, text)
        self.assertEqual(self.failures(doc, "inspect"), [])

    def test_unexpected_blocked(self):
        rc, doc, _ = self.run_cli(mode="blocked")
        self.assertEqual(rc, 1)
        self.assertIn("unexpected_blocked", self.failures(doc, "inspect"))

    def test_expected_blocked_passes(self):
        rc, doc, _ = self.run_cli(mode="blocked", corpus=make_run_corpus(self.tmp, expected_status="blocked"))
        self.assertEqual(rc, 0)
        self.assertEqual(self.failures(doc, "inspect"), [])

    def test_expected_blocked_but_ok(self):
        rc, doc, _ = self.run_cli(corpus=make_run_corpus(self.tmp, expected_status="blocked"))
        self.assertEqual(rc, 1)
        self.assertEqual(self.failures(doc, "inspect"), ["unexpected_ok"])
        self.assertEqual(self.failures(doc, "measure"), [])

    def test_render_without_image(self):
        rc, doc, _ = self.run_cli(mode="noimg")
        self.assertEqual(rc, 1)
        self.assertEqual(self.failures(doc, "render"), ["no_image", "image_sha_missing"])
        self.assertEqual(self.failures(doc, "inspect"), [])

    def test_render_without_reported_sha(self):
        rc, doc, _ = self.run_cli(mode="nosha")
        self.assertEqual(rc, 1)
        self.assertEqual(self.failures(doc, "render"), ["image_sha_missing"])

    def test_invalid_truth_toml_exit_two_before_running(self):
        corpus = make_run_corpus(self.tmp)
        truth = corpus / "boards" / BOARD_ID / "truth.toml"
        truth.write_text(truth.read_text() + "\nthis is = = not toml\n")
        rc, doc, text = self.run_cli(corpus=corpus)
        self.assertEqual(rc, 2)
        self.assertIsNone(doc)
        self.assertIn(f"boards/{BOARD_ID}/truth.toml: truth_invalid", text)
        self.assertNotIn("Traceback", text)

    def test_malformed_fact_exit_two(self):
        facts = default_facts()
        facts[1]["expect"] = "2"  # approx with a string expect used to raise TypeError mid-run
        del facts[2]["path"]  # used to raise KeyError
        rc, doc, text = self.run_cli(corpus=make_run_corpus(self.tmp, facts))
        self.assertEqual(rc, 2)
        self.assertIsNone(doc)
        self.assertIn("truth_bad_expect", text)
        self.assertIn("truth_missing_key", text)

    def test_results_complete_flag(self):
        rc, doc, _ = self.run_cli()
        self.assertEqual(rc, 0)
        self.assertTrue(doc["_meta"]["complete"])
        self.assertEqual(doc["summary"]["not_run"], [])

    def test_results_written_when_run_raises(self):
        with mock.patch.object(cr, "eval_fact", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                self.run_cli()
        doc = json.loads((self.tmp / "out" / "results.json").read_text())
        self.assertFalse(doc["_meta"]["complete"])
        self.assertEqual(doc["boards"], {})
        self.assertEqual(doc["summary"]["not_run"], [BOARD_ID])

    def test_reps_record_floor(self):
        _, doc, _ = self.run_cli()
        for rep in doc["boards"][BOARD_ID]["commands"]["measure"]["reps"]:
            self.assertIn("rss_floor_kib", rep)
            if rep["rss_kib"] is not None and rep["rss_floor_kib"] is not None:
                self.assertEqual(rep["floor_limited"], rep["rss_kib"] <= rep["rss_floor_kib"] * 1.05)

    def test_resolve_bin_not_found(self):
        empty = self.tmp / "empty"
        empty.mkdir()
        with mock.patch.dict(os.environ, {"PATH": str(empty)}):
            with self.assertRaises(cr.UsageError):
                cr.resolve_bin(None)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc = cr.main(["run", "--corpus", str(make_run_corpus(self.tmp))])
        self.assertEqual(rc, 2)
        self.assertIn("copperlens not found", err.getvalue())

    def test_relative_bin_and_corpus(self):
        make_fake_bin(self.tmp, "ok")
        make_run_corpus(self.tmp)
        old = os.getcwd()
        os.chdir(self.tmp)
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                rc = cr.main(["run", "--bin", "fakebin/copperlens", "--corpus", "corpus", "--out", "rel-out"])
        finally:
            os.chdir(old)
        self.assertEqual(rc, 0)
        doc = json.loads((self.tmp / "rel-out" / "results.json").read_text())
        self.assertEqual(doc["boards"][BOARD_ID]["l1"], "pass")

    def test_timeout_kills_hung_child(self):
        start = time.monotonic()
        rc, doc, _ = self.run_cli("--timeout", "1", mode="hang")
        elapsed = time.monotonic() - start
        self.assertEqual(rc, 1)
        self.assertIn("timeout", self.failures(doc, "inspect"))
        self.assertEqual(len(doc["boards"][BOARD_ID]["commands"]["inspect"]["reps"]), 1)
        self.assertLess(elapsed, 30)

    def test_repeat_one_exit_two(self):
        rc, doc, text = self.run_cli("--repeat", "1")
        self.assertEqual(rc, 2)
        self.assertIsNone(doc)

    def test_unknown_board_exit_two(self):
        rc, _, text = self.run_cli("--boards", "kicad-none-such")
        self.assertEqual(rc, 2)
        self.assertIn("unknown board", text)

    def test_spawn_measured_reports_rss(self):
        m = cr.spawn_measured([sys.executable, "-c", "print(1)"], self.tmp, 30)
        self.assertEqual(m.exit_code, 0)
        self.assertEqual(m.stdout.strip(), b"1")
        self.assertFalse(m.timed_out)
        if sys.platform.startswith("linux"):
            self.assertIsInstance(m.rss_kib, int)
            self.assertGreater(m.rss_kib, 0)
            self.assertIsInstance(m.floor_kib, int)


@unittest.skipUnless(hasattr(os, "killpg") and hasattr(os, "wait4"), "POSIX process groups and wait4")
class SpawnTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def script(self, body: str) -> Path:
        path = self.tmp / "wrap.sh"
        path.write_text("#!/bin/sh\n" + body)
        path.chmod(0o755)
        return path

    def assert_gone(self, pid: int) -> None:
        for _ in range(50):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            try:  # an unreaped zombie is dead too
                if Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1].startswith("Z"):
                    return
            except (OSError, IndexError):
                return
            time.sleep(0.1)
        os.kill(pid, 9)
        self.fail(f"process {pid} survived the timeout")

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux RSS inheritance")
    def test_rss_does_not_include_parent_peak(self):
        big = bytearray(256 * 1024 * 1024)
        for i in range(0, len(big), 4096):
            big[i] = 1
        try:
            m = cr.spawn_measured([sys.executable, "-I", "-S", "-c", "pass"], self.tmp, 30)
        finally:
            del big
        self.assertEqual(m.exit_code, 0)
        self.assertLess(m.rss_kib, 128 * 1024, "child RSS includes the parent's 256 MiB")
        # The helper's own peak is an upper bound of what the child inherits (fork or vfork).
        self.assertLess(m.floor_kib, 128 * 1024)

    def test_timeout_kills_grandchild(self):
        pidfile = self.tmp / "pid"
        wrap = self.script(f"sleep 30 &\necho $! > {pidfile}\nwait\n")
        start = time.monotonic()
        m = cr.spawn_measured([str(wrap)], self.tmp, 1)
        self.assertLess(time.monotonic() - start, 10)
        self.assertTrue(m.timed_out)
        self.assert_gone(int(pidfile.read_text()))

    def test_orphan_holding_pipes_does_not_block(self):
        pidfile = self.tmp / "pid"
        wrap = self.script(f"sleep 30 &\necho $! > {pidfile}\nexit 0\n")
        start = time.monotonic()
        m = cr.spawn_measured([str(wrap)], self.tmp, 1)
        self.assertLess(time.monotonic() - start, 10)
        self.assertTrue(m.timed_out)
        self.assertEqual(m.exit_code, 0)
        self.assert_gone(int(pidfile.read_text()))

    def test_spawn_failure_reported(self):
        m = cr.spawn_measured([str(self.tmp / "missing")], self.tmp, 10)
        self.assertEqual(m.exit_code, 127)
        self.assertIn(b"cannot spawn", m.stderr)
        self.assertFalse(m.timed_out)

    def test_parse_helper_report(self):
        r = cr.parse_helper_report(b"0 2048 1024 1500000")
        self.assertEqual(r.exit_code, 0)
        self.assertEqual(r.floor_kib, 1024)
        self.assertEqual(r.wall_ms, 1.5)
        self.assertIsNone(cr.parse_helper_report(b"0 2048 -1 10").floor_kib)
        self.assertIsNone(cr.parse_helper_report(b"").exit_code)

    def test_l1_view_keeps_only_compared_fields(self):
        doc = {"ok": True, "status": "ok", "data": {"sha256": "a" * 64, "layers": [1, 2, 3]}, "diagnostics": []}
        self.assertEqual(cr.l1_view(doc), {"ok": True, "status": "ok", "data": {"sha256": "a" * 64}})
        self.assertIsNone(cr.l1_view(None))


class TemplateBudgetTests(unittest.TestCase):
    """manifest run.timeout_s and the nightly template's step timeouts must stay consistent (BP-001)."""

    def setUp(self) -> None:
        corpus = cr.default_corpus()
        self.manifest = cr.load_manifest(corpus)
        self.template = (corpus / "templates" / "copperlens-nightly-regression.yml").read_text()

    def step_timeout_min(self, step_name: str) -> int:
        lines = self.template.splitlines()
        start = lines.index(f"      - name: {step_name}")
        for line in lines[start + 1:]:
            if line.startswith("      - "):
                break
            if line.strip().startswith("timeout-minutes:"):
                return int(line.split(":", 1)[1])
        self.fail(f"step {step_name!r} has no timeout-minutes")

    def test_hung_corpus_fits_run_step(self):
        boards = len(self.manifest["boards"])
        worst_s = boards * len(cr.COMMANDS) * self.manifest["run"]["timeout_s"]
        self.assertLessEqual(worst_s, self.step_timeout_min("run corpus (L1/L2)") * 60)

    def test_steps_fit_job(self):
        job = int(re.search(r"\n    timeout-minutes: (\d+)", self.template).group(1))
        steps = self.step_timeout_min("build copperlens (release)") + self.step_timeout_min("run corpus (L1/L2)")
        self.assertLess(steps, job)

    def test_baseline_not_limited_to_successful_runs(self):
        self.assertNotIn("--status success", self.template)
        self.assertIn("--status completed", self.template)
        upload = self.template[self.template.index("actions/upload-artifact"):]
        self.assertIn("if: always()", upload.split("- name:")[0])


INSPECT_DOC = {
    "ok": True,
    "status": "ok",
    "data": {
        "files": [{"path": "board.zip!/a.gtl", "format": "gerber"}, {"path": "board.zip!/b.drl", "format": "excellon"}],
        "board": {"copper_layer_count": 4, "outline": {"width_nm": 50000000}},
    },
}
AUDIT_DOC = {
    "data": {"checks": [
        {"check": "copper_spacing", "scope": "layer:board.zip!/a.gtl", "verdict": "fail"},
        {"check": "copper_spacing", "scope": "board", "verdict": "pass"},
    ]}
}


class PathAndFactTests(unittest.TestCase):
    def test_resolve_path_dotted(self):
        self.assertEqual(cr.resolve_path(INSPECT_DOC, "data.board.copper_layer_count"), 4)

    def test_resolve_path_index(self):
        self.assertEqual(cr.resolve_path(INSPECT_DOC, "data.files[1].format"), "excellon")

    def test_resolve_path_select(self):
        self.assertEqual(cr.resolve_path(INSPECT_DOC, "data.files[path=board.zip!/a.gtl].format"), "gerber")

    def test_resolve_path_multi_key_select(self):
        self.assertEqual(cr.resolve_path(AUDIT_DOC, "data.checks[check=copper_spacing].verdict"), "fail")
        self.assertEqual(cr.resolve_path(AUDIT_DOC, "data.checks[check=copper_spacing,scope=board].verdict"), "pass")

    def test_resolve_path_len(self):
        self.assertEqual(cr.resolve_path(INSPECT_DOC, "len(data.files)"), 2)
        self.assertIs(cr.resolve_path(INSPECT_DOC, "len(data.board.copper_layer_count)"), cr.MISSING)

    def test_resolve_path_missing(self):
        for expr in ("data.nope", "data.files[5]", "data.files[path=x].format", "data.board.outline.height_nm", "bad[["):
            self.assertIs(cr.resolve_path(INSPECT_DOC, expr), cr.MISSING, expr)

    def fact(self, **kw) -> dict:
        base = {"name": "f", "command": "inspect", "path": "data.board.outline.width_nm", "op": "eq",
                "expect": 50000000, "source": "x"}
        base.update(kw)
        return base

    def test_eval_fact_eq(self):
        self.assertEqual(cr.eval_fact(self.fact(), {"inspect": INSPECT_DOC})["result"], "pass")
        self.assertEqual(cr.eval_fact(self.fact(expect=1), {"inspect": INSPECT_DOC})["result"], "fail")

    def test_eval_fact_approx_abs_tol(self):
        docs = {"inspect": INSPECT_DOC}
        self.assertEqual(cr.eval_fact(self.fact(op="approx", expect=50400000, abs_tol=500000), docs)["result"], "pass")
        self.assertEqual(cr.eval_fact(self.fact(op="approx", expect=50600000, abs_tol=500000), docs)["result"], "fail")

    def test_eval_fact_approx_rel_tol(self):
        docs = {"inspect": INSPECT_DOC}
        self.assertEqual(cr.eval_fact(self.fact(op="approx", expect=51000000, rel_tol=0.05), docs)["result"], "pass")
        self.assertEqual(cr.eval_fact(self.fact(op="approx", expect=60000000, rel_tol=0.05), docs)["result"], "fail")

    def test_eval_fact_in(self):
        f = self.fact(path="status", op="in", expect=["ok", "blocked"])
        self.assertEqual(cr.eval_fact(f, {"inspect": INSPECT_DOC})["result"], "pass")

    def test_eval_fact_xfail_and_xpass(self):
        docs = {"inspect": INSPECT_DOC}
        self.assertEqual(cr.eval_fact(self.fact(expect=1, xfail="known"), docs)["result"], "xfail")
        self.assertEqual(cr.eval_fact(self.fact(xfail="known"), docs)["result"], "xpass")

    def test_eval_fact_missing_doc_or_path(self):
        r = cr.eval_fact(self.fact(), {"inspect": None})
        self.assertEqual((r["result"], r["actual"]), ("fail", None))
        r = cr.eval_fact(self.fact(path="data.nope"), {"inspect": INSPECT_DOC})
        self.assertEqual((r["result"], r["actual"]), ("fail", None))

    def test_extract_metrics_missing_fields(self):
        m = cr.extract_metrics("inspect", {"ok": True, "data": {"board": {"outline": None}}})
        self.assertIsNone(m["outline_width_nm"])
        self.assertIsNone(m["diagnostics_count"])
        m = cr.extract_metrics("measure", {"data": {"layers": [{"copper_area": None}, {"copper_area": {"not_applicable": "x"}}]}})
        self.assertIsNone(m["copper_area_mm2_sum"])
        self.assertEqual(m["non_certified_count"], 0)

    def test_scrub(self):
        roots = [("/x/root", "<home>"), ("/x/root/corpus", "<corpus>")]
        self.assertEqual(cr.scrub("a /x/root/corpus/b /x/root/c", roots), "a <corpus>/b <home>/c")


def results_doc(**cmd_overrides) -> dict:
    cmd = {
        "l1": "pass", "l1_failures": [], "wall_ms": 100.0, "rss_kib": 1000, "floor_limited": False,
        "metrics": {"status": "ok", "diagnostics_count": 0, "copper_layer_count": 2, "total_hits": 100},
    }
    cmd.update(cmd_overrides)
    return {
        "_meta": {"schema": "corpus-results/1", "copperlens_version": "copperlens 0.0.0", "runner_version": "1.0.0"},
        "boards": {BOARD_ID: {"l1": "pass", "l2": "pass", "facts": [],
                              "commands": {"inspect": copy.deepcopy(cmd)}}},
        "summary": {},
    }


class DiffTests(unittest.TestCase):
    def test_drift_values(self):
        self.assertEqual(cr.drift(100, 115), 0.15)
        self.assertEqual(cr.drift(0, 0), 0.0)
        self.assertEqual(cr.drift(0, 5), math.inf)
        self.assertEqual(cr.drift(100, 80), 0.2)

    def metric_row(self, md: str, metric: str) -> str:
        return next(line for line in md.splitlines() if line.startswith(f"| {BOARD_ID} | inspect | {metric} |"))

    def test_diff_threshold_flagging(self):
        base = results_doc()
        cur = results_doc()
        cur["boards"][BOARD_ID]["commands"]["inspect"]["metrics"]["total_hits"] = 116
        md = cr.render_diff_markdown(base, cur, 0.15)
        self.assertTrue(self.metric_row(md, "total_hits").endswith("| +16.0% | **DRIFT** |"))
        cur["boards"][BOARD_ID]["commands"]["inspect"]["metrics"]["total_hits"] = 115
        md = cr.render_diff_markdown(base, cur, 0.15)
        self.assertNotIn("DRIFT", self.metric_row(md, "total_hits"))
        self.assertIn("| board | command | metric | base | cur | delta% | flag |", md)

    def test_diff_wall_ms_advisory(self):
        md = cr.render_diff_markdown(results_doc(), results_doc(wall_ms=200.0), 0.15)
        self.assertIn("**DRIFT** (advisory)", self.metric_row(md, "wall_ms"))

    def test_diff_skips_floor_limited_rss(self):
        md = cr.render_diff_markdown(results_doc(), results_doc(rss_kib=5000, floor_limited=True), 0.15)
        self.assertNotIn(f"| {BOARD_ID} | inspect | rss_kib |", md)
        md = cr.render_diff_markdown(results_doc(), results_doc(rss_kib=5000), 0.15)
        self.assertIn("**DRIFT**", self.metric_row(md, "rss_kib"))

    def test_diff_status_changes(self):
        cur = results_doc(l1="fail", l1_failures=["panic"])
        cur["boards"][BOARD_ID]["l1"] = "fail"
        cur["boards"]["eagle-new-board"] = copy.deepcopy(cur["boards"][BOARD_ID])
        md = cr.render_diff_markdown(results_doc(), cur, 0.15)
        self.assertIn("- added board `eagle-new-board`", md)
        self.assertIn(f"- `{BOARD_ID}` L1: pass -> fail", md)


class DiffCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.tmp = Path(self._td.name)

    def tearDown(self) -> None:
        self._td.cleanup()

    def write(self, name: str, doc: dict) -> str:
        p = self.tmp / name
        p.write_text(json.dumps(doc))
        return str(p)

    def diff(self, *args: str) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cr.main(["diff", "--corpus", str(self.tmp), *args])
        return rc, out.getvalue() + err.getvalue()

    def test_diff_self_no_drift_exit_zero(self):
        a = self.write("a.json", results_doc())
        rc, text = self.diff(a, a, "--out", str(self.tmp / "d.md"))
        self.assertEqual(rc, 0)
        self.assertIn("0 drift flags", text)
        self.assertNotIn("DRIFT", (self.tmp / "d.md").read_text())

    def test_fail_on_drift_exit_one(self):
        a = self.write("a.json", results_doc())
        cur = results_doc()
        cur["boards"][BOARD_ID]["commands"]["inspect"]["metrics"]["total_hits"] = 200
        b = self.write("b.json", cur)
        self.assertEqual(self.diff(a, b)[0], 0)
        self.assertEqual(self.diff(a, b, "--fail-on-drift")[0], 1)

    def test_fail_on_drift_ignores_advisory(self):
        a = self.write("a.json", results_doc())
        b = self.write("b.json", results_doc(wall_ms=500.0))
        self.assertEqual(self.diff(a, b, "--fail-on-drift")[0], 0)

    def test_diff_bad_schema_exit_two(self):
        a = self.write("a.json", results_doc())
        b = self.write("b.json", {"_meta": {"schema": "other"}, "boards": {}})
        self.assertEqual(self.diff(a, b)[0], 2)


if __name__ == "__main__":
    unittest.main()

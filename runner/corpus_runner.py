#!/usr/bin/env python3
"""Corpus runner for copperlens: verify / pack / run / diff.

Single file, Python 3.11+ standard library only.

  verify  static compliance gate (layout, licenses, provenance, zip safety, PII)
  run     L1 (exit/ok/structure, repeat determinism, wall time, peak RSS) + L2 (truth facts)
  diff    L3 Markdown comparison of two results.json files
  pack    deterministic zip of a directory (sorted, 1980-01-01, deflate 9, 0644)

Exit codes: 0 = ok, 1 = problems / failures, 2 = usage or environment error.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import os
import platform
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import zipfile
from dataclasses import dataclass
from pathlib import Path

RUNNER_VERSION = "1.0.0"

BOARD_ID_RE = re.compile(
    r"^(kicad|eagle|altium|easyeda|diptrace|allegro|orcad|siemens|protel|circuitmaker|designspark)"
    r"-[a-z0-9][a-z0-9-]{1,40}$"
)
ALLOWED_FILES = frozenset({"board.zip", "meta.toml", "truth.toml", "LICENSE", "NOTICE"})
REQUIRED_FILES = ALLOWED_FILES - {"NOTICE"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
AUDIT_PROFILES = ("jlcpcb", "pcbway", "oshpark")
COMMANDS = ("inspect", "measure", "audit", "render")
FACT_OPS = ("eq", "approx", "in")
PACKAGING = ("upstream-zip", "repacked")
FACT_NAME_RE = re.compile(r"^[a-z0-9_]+$")

# PII patterns. The user-home pattern is assembled from pieces so that this
# file never contains a literal user-home path prefix.
_EMAIL = r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"
_UNIX_HOME = "/" + "(?:" + "home" + "|" + "Users" + "|" + "Volumes" + r")/[^/\s]+"
_DRIVE = r"(?<![A-Za-z0-9])[A-Za-z]:[\\/]"
_UNC = r"\\\\[A-Za-z0-9._$-]+\\[A-Za-z0-9._$-]+"
_OWNER = re.escape("TJ.B_Owner")
PII_PATTERNS = (
    ("email", re.compile(_EMAIL)),
    ("home_path", re.compile(_UNIX_HOME)),
    ("drive_path", re.compile(_DRIVE)),
    ("unc_path", re.compile(_UNC)),
    ("owner_attr", re.compile(_OWNER)),
)

ARCHIVE_EXTS = (".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz")
ARCHIVE_MAGIC = (
    b"PK\x03\x04",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07",
    b"\x1f\x8b",
    b"BZh",
    b"\xfd7zXZ\x00",
)

POLICY_LIST_KEYS = ("license_whitelist", "notice_required", "share_alike", "categories", "forbidden_keywords")
POLICY_INT_KEYS = (
    "min_boards_per_category",
    "min_boards_total",
    "min_truth_facts",
    "max_board_zip_bytes",
    "max_member_bytes",
    "max_total_uncompressed_bytes",
    "max_members",
    "max_compression_ratio",
)
BOARD_ENTRY_KEYS = frozenset({"id", "eda", "category", "path"})
BOARD_ENTRY_OPTIONAL = frozenset({"audit_profile"})

META_STR_KEYS = (
    "id",
    "title",
    "eda",
    "eda_version",
    "eda_version_source",
    "category",
    "source_repo",
    "source_commit",
    "source_url",
    "license",
    "license_url",
    "license_evidence",
    "attribution",
    "retrieved",
    "packaging",
    "upstream_sha256",
    "board_zip_sha256",
)
META_REQUIRED = frozenset(META_STR_KEYS) | {"schema_version", "files"}
META_OPTIONAL = frozenset({"modifications", "notes"})
FILE_KEYS = frozenset({"member", "sha256", "upstream_path", "upstream_sha256"})
MOD_KEYS = frozenset({"member", "kind", "description", "upstream_sha256", "sha256"})
TRUTH_KEYS = frozenset({"schema_version", "board", "expected_status", "unrecognized_ok", "facts"})
FACT_KEYS = frozenset({"name", "command", "path", "op", "expect", "source", "abs_tol", "rel_tol", "xfail"})


@dataclass(frozen=True)
class Problem:
    scope: str
    code: str
    detail: str


class UsageError(Exception):
    """Usage or environment error (exit code 2)."""


# ---------------------------------------------------------------- loading


def default_corpus() -> Path:
    return Path(__file__).resolve().parent.parent


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_toml(path: Path) -> dict:
    with open(path, "rb") as f:
        return tomllib.load(f)


def load_manifest(corpus: Path) -> dict:
    path = corpus / "manifest.toml"
    if not path.is_file():
        raise UsageError(f"manifest not found: {path.name} in corpus directory")
    try:
        return load_toml(path)
    except tomllib.TOMLDecodeError as exc:
        raise UsageError(f"manifest.toml: {exc}") from exc


# ---------------------------------------------------------------- manifest


def _is_str_list(value: object) -> bool:
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def check_policy(manifest: dict) -> list[Problem]:
    """Problems that make the policy unusable (verification stops on any)."""
    out: list[Problem] = []
    p = "manifest"
    if manifest.get("schema_version") != 1:
        out.append(Problem(p, "manifest_schema", "schema_version must be 1"))
    policy = manifest.get("policy")
    run = manifest.get("run")
    if not isinstance(policy, dict):
        return out + [Problem(p, "manifest_missing_key", "[policy]")]
    if not isinstance(run, dict):
        out.append(Problem(p, "manifest_missing_key", "[run]"))
    for key in POLICY_LIST_KEYS:
        if key not in policy:
            out.append(Problem(p, "manifest_missing_key", f"policy.{key}"))
        elif not _is_str_list(policy[key]):
            out.append(Problem(p, "manifest_type", f"policy.{key} must be a list of strings"))
    for key in POLICY_INT_KEYS:
        if key not in policy:
            out.append(Problem(p, "manifest_missing_key", f"policy.{key}"))
        elif not _is_int(policy[key]):
            out.append(Problem(p, "manifest_type", f"policy.{key} must be an integer"))
    ce = policy.get("category_eda")
    if not isinstance(ce, dict) or not all(_is_str_list(v) for v in ce.values()):
        out.append(Problem(p, "manifest_type", "policy.category_eda must map category -> list of eda"))
    if out:
        return out
    wl, nr, sa = set(policy["license_whitelist"]), set(policy["notice_required"]), set(policy["share_alike"])
    if not nr <= wl:
        out.append(Problem(p, "manifest_policy", "notice_required must be a subset of license_whitelist"))
    if not sa <= nr:
        out.append(Problem(p, "manifest_policy", "share_alike must be a subset of notice_required"))
    if set(ce) != set(policy["categories"]):
        out.append(Problem(p, "manifest_policy", "policy.category_eda keys must equal policy.categories"))
    if isinstance(run, dict):
        if run.get("audit_profile") not in AUDIT_PROFILES:
            out.append(Problem(p, "manifest_run", f"run.audit_profile must be one of {', '.join(AUDIT_PROFILES)}"))
        if not _is_int(run.get("repeat")) or run["repeat"] < 2:
            out.append(Problem(p, "manifest_run", "run.repeat must be an integer >= 2"))
        if not _is_int(run.get("render_dpi")):
            out.append(Problem(p, "manifest_run", "run.render_dpi must be an integer"))
        if not _is_number(run.get("drift_threshold")):
            out.append(Problem(p, "manifest_run", "run.drift_threshold must be a number"))
        if not _is_number(run.get("timeout_s")) or run["timeout_s"] <= 0:
            out.append(Problem(p, "manifest_run", "run.timeout_s must be a positive number"))
    return out


def check_manifest(manifest: dict) -> list[Problem]:
    out = check_policy(manifest)
    if out:
        return out
    policy = manifest["policy"]
    p = "manifest"
    boards = manifest.get("boards", [])
    if not isinstance(boards, list) or not all(isinstance(b, dict) for b in boards):
        return [Problem(p, "manifest_type", "[[boards]] must be an array of tables")]
    seen: set[str] = set()
    for i, b in enumerate(boards):
        label = f"boards[{i}]"
        missing = sorted(BOARD_ENTRY_KEYS - set(b))
        unknown = sorted(set(b) - BOARD_ENTRY_KEYS - BOARD_ENTRY_OPTIONAL)
        for key in missing:
            out.append(Problem(p, "manifest_board_missing_key", f"{label}: {key}"))
        for key in unknown:
            out.append(Problem(p, "manifest_board_unknown_key", f"{label}: {key}"))
        if missing:
            continue
        bid, eda, cat, path = b["id"], b["eda"], b["category"], b["path"]
        if not all(isinstance(x, str) for x in (bid, eda, cat, path)):
            out.append(Problem(p, "manifest_type", f"{label}: id/eda/category/path must be strings"))
            continue
        label = f"{label} ({bid})"
        if not BOARD_ID_RE.match(bid):
            out.append(Problem(p, "manifest_board_id", f"{label}: id does not match the board id pattern"))
        if bid in seen:
            out.append(Problem(p, "manifest_board_id", f"{label}: duplicate id"))
        seen.add(bid)
        if bid.split("-")[0] != eda:
            out.append(Problem(p, "manifest_board_id_prefix", f"{label}: id prefix must equal eda {eda!r}"))
        if path != f"boards/{bid}":
            out.append(Problem(p, "manifest_board_path", f"{label}: path must be 'boards/{bid}'"))
        if cat not in policy["categories"]:
            out.append(Problem(p, "manifest_board_category", f"{label}: unknown category {cat!r}"))
        elif eda not in policy["category_eda"][cat]:
            out.append(Problem(p, "manifest_board_eda", f"{label}: eda {eda!r} not allowed in category {cat!r}"))
        if "audit_profile" in b and b["audit_profile"] not in AUDIT_PROFILES:
            out.append(Problem(p, "manifest_board_profile", f"{label}: unknown audit_profile"))
    return out


# ---------------------------------------------------------------- scanners


def scan_pii(data: bytes, where: str, scope: str) -> list[Problem]:
    text = data.decode("latin-1")
    out = []
    for kind, rx in PII_PATTERNS:
        for m in rx.finditer(text):
            out.append(Problem(scope, f"pii_{kind}", f"{where}: {m.group(0)[:60]!r}"))
    return out


def scan_keywords(data: bytes, where: str, keywords: list[str], scope: str) -> list[Problem]:
    text = data.decode("latin-1")
    out = []
    for k in keywords:
        rx = re.compile(r"(?<![A-Za-z0-9])" + re.escape(k) + r"(?![A-Za-z0-9])", re.I)
        if rx.search(text):
            out.append(Problem(scope, "forbidden_keyword", f"{where}: {k!r}"))
    return out


# ---------------------------------------------------------------- board dir / zip


def check_board_dir(board_dir: Path, policy: dict) -> list[Problem]:
    scope = board_dir.name
    if board_dir.is_symlink() or not board_dir.is_dir():
        return [Problem(scope, "board_symlink" if board_dir.is_symlink() else "board_missing", "not a directory")]
    out = []
    names = set()
    with os.scandir(board_dir) as it:
        for entry in it:
            names.add(entry.name)
            if entry.is_symlink():
                out.append(Problem(scope, "board_symlink", entry.name))
            elif entry.is_dir() or entry.name not in ALLOWED_FILES:
                out.append(Problem(scope, "board_unexpected_file", entry.name))
    for name in sorted(REQUIRED_FILES - names):
        out.append(Problem(scope, "board_missing_file", name))
    lic = board_dir / "LICENSE"
    if "LICENSE" in names and lic.is_file() and not lic.is_symlink() and lic.stat().st_size == 0:
        out.append(Problem(scope, "license_empty", "LICENSE is empty"))
    return out


def _unsafe_member_name(name: str) -> bool:
    return (
        name.startswith(("/", "\\"))
        or "\\" in name
        or re.match(r"^[A-Za-z]:", name) is not None
        or ".." in name.split("/")
    )


def check_zip(path: Path, policy: dict, scope: str) -> tuple[list[Problem], dict[str, str | None]]:
    """Validate a board zip. Returns problems and {member: sha256 or None if unread}."""
    out: list[Problem] = []
    members: dict[str, str | None] = {}
    size = path.stat().st_size
    if size > policy["max_board_zip_bytes"]:
        out.append(Problem(scope, "zip_too_large", f"{size} bytes > {policy['max_board_zip_bytes']}"))
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        return out + [Problem(scope, "zip_invalid", str(exc))], members
    keywords = policy["forbidden_keywords"]
    with zf:
        infos = zf.infolist()
        files = [i for i in infos if not i.is_dir()]
        if len(files) > policy["max_members"]:
            return out + [Problem(scope, "zip_too_many_members", f"{len(files)} > {policy['max_members']}")], members
        seen: set[str] = set()
        total = 0
        total_reported = False
        for info in infos:
            name = info.filename
            if name in seen:
                out.append(Problem(scope, "zip_duplicate_member", name))
                continue
            seen.add(name)
            if _unsafe_member_name(name):
                out.append(Problem(scope, "zip_unsafe_path", name))
                continue
            if info.is_dir():
                continue
            members[name] = None
            if info.flag_bits & 0x1:
                out.append(Problem(scope, "zip_encrypted", name))
                continue
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                out.append(Problem(scope, "zip_symlink_member", name))
                continue
            if info.file_size > policy["max_member_bytes"]:
                out.append(Problem(scope, "zip_member_too_large", f"{name}: {info.file_size} bytes"))
                continue
            total += info.file_size
            if total > policy["max_total_uncompressed_bytes"] and not total_reported:
                out.append(Problem(scope, "zip_total_too_large", f"> {policy['max_total_uncompressed_bytes']} bytes"))
                total_reported = True
            if info.file_size / max(info.compress_size, 1) > policy["max_compression_ratio"]:
                out.append(Problem(scope, "zip_ratio", f"{name}: ratio > {policy['max_compression_ratio']}"))
                continue
            if name.lower().endswith(ARCHIVE_EXTS):
                out.append(Problem(scope, "zip_nested_archive", name))
                continue
            try:
                with zf.open(info) as f:
                    data = f.read(policy["max_member_bytes"] + 1)
            except zipfile.BadZipFile as exc:
                out.append(Problem(scope, "zip_crc", f"{name}: {exc}"))
                continue
            except (NotImplementedError, RuntimeError, OSError) as exc:
                out.append(Problem(scope, "zip_unreadable", f"{name}: {exc}"))
                continue
            if len(data) > policy["max_member_bytes"]:
                out.append(Problem(scope, "zip_member_too_large", f"{name}: actual size exceeds header"))
                continue
            if data.startswith(ARCHIVE_MAGIC):
                out.append(Problem(scope, "zip_nested_archive", f"{name} (magic)"))
                continue
            members[name] = sha256_bytes(data)
            out += scan_pii(data, name, scope)
            out += scan_keywords(data, name, keywords, scope)
        out += scan_pii("\n".join(i.filename for i in infos).encode("utf-8"), "zip member names", scope)
        out += scan_pii(zf.comment, "zip comment", scope)
    return out, members


# ---------------------------------------------------------------- meta / provenance


def check_meta(meta: dict, board_id: str, policy: dict, zip_sha256: str | None) -> list[Problem]:
    s = board_id
    out = []
    for key in sorted(set(meta) - META_REQUIRED - META_OPTIONAL):
        out.append(Problem(s, "meta_unknown_key", key))
    for key in sorted(META_REQUIRED - set(meta)):
        out.append(Problem(s, "meta_missing_key", key))
    for key in META_STR_KEYS:
        if key in meta and not isinstance(meta[key], str):
            out.append(Problem(s, "meta_type", f"{key} must be a string"))
    if "files" in meta and not (isinstance(meta["files"], list) and all(isinstance(f, dict) for f in meta["files"])):
        out.append(Problem(s, "meta_type", "files must be an array of tables"))
    if "modifications" in meta and not (
        isinstance(meta["modifications"], list) and all(isinstance(m, dict) for m in meta["modifications"])
    ):
        out.append(Problem(s, "meta_type", "modifications must be an array of tables"))
    if "notes" in meta and not isinstance(meta["notes"], str):
        out.append(Problem(s, "meta_type", "notes must be a string"))
    if out:
        return out
    if meta["schema_version"] != 1:
        out.append(Problem(s, "meta_schema", "schema_version must be 1"))
    mid, eda, cat = meta["id"], meta["eda"], meta["category"]
    if mid != board_id or not BOARD_ID_RE.match(mid):
        out.append(Problem(s, "meta_id", f"id {mid!r} must equal the directory name and match the id pattern"))
    if mid.split("-")[0] != eda:
        out.append(Problem(s, "meta_id_prefix", f"id prefix must equal eda {eda!r}"))
    if cat not in policy["categories"]:
        out.append(Problem(s, "meta_category", f"unknown category {cat!r}"))
    elif eda not in policy["category_eda"][cat]:
        out.append(Problem(s, "meta_eda", f"eda {eda!r} not allowed in category {cat!r}"))
    if meta["license"] not in policy["license_whitelist"]:
        out.append(Problem(s, "license_not_allowed", meta["license"]))
    repo, commit = meta["source_repo"], meta["source_commit"]
    if not COMMIT_RE.match(commit):
        out.append(Problem(s, "meta_commit", "source_commit must be 40 lowercase hex"))
    if not repo.startswith("https://"):
        out.append(Problem(s, "meta_url", "source_repo must start with https://"))
    for key in ("source_url", "license_url"):
        url = meta[key]
        if not (url.startswith(repo.rstrip("/") + "/") and commit in url):
            out.append(Problem(s, "meta_url", f"{key} must start with source_repo and contain source_commit"))
    if not DATE_RE.match(meta["retrieved"]):
        out.append(Problem(s, "meta_date", "retrieved must be YYYY-MM-DD"))
    if meta["packaging"] not in PACKAGING:
        out.append(Problem(s, "meta_packaging", f"packaging must be one of {', '.join(PACKAGING)}"))
    for key in ("upstream_sha256", "board_zip_sha256"):
        if not SHA256_RE.match(meta[key]):
            out.append(Problem(s, "meta_sha", f"{key} must be 64 lowercase hex"))
    if zip_sha256 is not None and meta["board_zip_sha256"] != zip_sha256:
        out.append(Problem(s, "board_zip_sha_mismatch", "board_zip_sha256 != sha256(board.zip)"))
    for key in ("attribution", "license_evidence", "eda_version_source", "title"):
        if not meta[key].strip():
            out.append(Problem(s, "meta_empty", f"{key} must not be empty"))
    return out


def check_notice(meta: dict, notice: bytes | None, policy: dict, scope: str) -> list[Problem]:
    lic = meta.get("license")
    out = []
    if notice is None:
        if lic in policy["notice_required"]:
            out.append(Problem(scope, "notice_missing", f"NOTICE required for {lic}"))
        return out
    text = notice.decode("utf-8", errors="replace")
    if str(meta.get("source_commit")) not in text or str(lic) not in text:
        out.append(Problem(scope, "notice_incomplete", "NOTICE must name the source_commit and the license"))
    if lic in policy["share_alike"] and "distributed under" not in text:
        out.append(Problem(scope, "notice_share_alike", f"NOTICE must state the directory is distributed under {lic}"))
    return out


def check_files_table(meta: dict, members: dict[str, str | None], scope: str) -> list[Problem]:
    out = []
    table: dict[str, dict] = {}
    for i, f in enumerate(meta.get("files", [])):
        if set(f) != FILE_KEYS or not all(isinstance(v, str) for v in f.values()):
            out.append(Problem(scope, "files_bad_entry", f"files[{i}] must have exactly string keys {sorted(FILE_KEYS)}"))
            continue
        if f["member"] in table:
            out.append(Problem(scope, "files_bad_entry", f"duplicate member {f['member']}"))
        table[f["member"]] = f
    for name in sorted(set(members) - set(table)):
        out.append(Problem(scope, "files_missing_member", f"zip member not listed in meta.files: {name}"))
    for name in sorted(set(table) - set(members)):
        out.append(Problem(scope, "files_extra_member", f"meta.files member not in zip: {name}"))
    for name in sorted(set(table) & set(members)):
        if members[name] is not None and table[name]["sha256"] != members[name]:
            out.append(Problem(scope, "files_sha_mismatch", name))
    return out


def upstream_listing_sha256(files: list[dict]) -> str:
    lines = "".join(f"{f['upstream_sha256']}  {f['upstream_path']}\n" for f in sorted(files, key=lambda f: f["upstream_path"]))
    return sha256_bytes(lines.encode("utf-8"))


def check_provenance(meta: dict, scope: str) -> list[Problem]:
    out = []
    files = [f for f in meta.get("files", []) if set(f) == FILE_KEYS]
    mods = meta.get("modifications", [])
    by_member = {f["member"]: f for f in files}
    if meta.get("packaging") == "upstream-zip":
        if mods:
            out.append(Problem(scope, "provenance_modified_upstream_zip", "upstream-zip boards must not have modifications"))
        if meta.get("upstream_sha256") != meta.get("board_zip_sha256"):
            out.append(Problem(scope, "provenance_upstream_sha", "upstream-zip: upstream_sha256 must equal board_zip_sha256"))
        for f in files:
            if f["sha256"] != f["upstream_sha256"]:
                out.append(Problem(scope, "provenance_file_sha", f"{f['member']}: sha256 != upstream_sha256"))
            if not f["upstream_path"].endswith("!/" + f["member"]):
                out.append(Problem(scope, "provenance_upstream_path", f"{f['member']}: upstream_path must end with '!/<member>'"))
        return out
    if meta.get("packaging") != "repacked":
        return out
    if meta.get("upstream_sha256") != upstream_listing_sha256(files):
        out.append(Problem(scope, "provenance_upstream_sha", "repacked: upstream_sha256 != listing sha256 of files"))
    modified: set[str] = set()
    for i, m in enumerate(mods):
        label = f"modifications[{i}]"
        if set(m) != MOD_KEYS or not all(isinstance(v, str) for v in m.values()):
            out.append(Problem(scope, "provenance_modification", f"{label}: keys must be exactly {sorted(MOD_KEYS)}"))
            continue
        f = by_member.get(m["member"])
        if m["kind"] != "redaction":
            out.append(Problem(scope, "provenance_modification", f"{label}: kind must be 'redaction'"))
        if f is None:
            out.append(Problem(scope, "provenance_modification", f"{label}: unknown member {m['member']}"))
            continue
        modified.add(m["member"])
        if m["sha256"] != f["sha256"]:
            out.append(Problem(scope, "provenance_modification", f"{label}: sha256 != current member sha256"))
        if m["upstream_sha256"] != f["upstream_sha256"] or m["upstream_sha256"] == m["sha256"]:
            out.append(Problem(scope, "provenance_modification", f"{label}: upstream_sha256 must match files and differ from sha256"))
        if not m["description"].strip():
            out.append(Problem(scope, "provenance_modification", f"{label}: empty description"))
    for f in files:
        if f["member"] not in modified and f["sha256"] != f["upstream_sha256"]:
            out.append(Problem(scope, "provenance_file_sha", f"{f['member']}: changed without a modification record"))
    return out


# ---------------------------------------------------------------- truth


_PATH_TOKEN_RE = re.compile(
    r"\.?([A-Za-z_][A-Za-z0-9_]*)"
    r"|\[(\d+)\]"
    r"|\[([A-Za-z_][A-Za-z0-9_]*=[^\],]*(?:,[A-Za-z_][A-Za-z0-9_]*=[^\],]*)*)\]"
)


def parse_path(expr: str) -> list[tuple]:
    """Parse a truth path.

    Grammar: optional len(...) wrapper around dotted keys, [N] indexes and
    selectors [k=v] / [k1=v1,k2=v2]. A selector picks the FIRST list element
    whose str(item[k]) == v for every pair. Raises ValueError on bad syntax.
    Tokens: ('key', name) | ('index', n) | ('select', ((k, v), ...)) | ('len', None) last.
    """
    if not isinstance(expr, str):
        raise ValueError("path must be a string")
    inner, is_len = expr, False
    if expr.startswith("len(") and expr.endswith(")"):
        inner, is_len = expr[4:-1], True
    tokens: list[tuple] = []
    pos = 0
    while pos < len(inner):
        m = _PATH_TOKEN_RE.match(inner, pos)
        if m is None or (pos == 0 and inner.startswith(".")):
            raise ValueError(f"bad path syntax at offset {pos}: {expr!r}")
        if m.group(1) is not None:
            tokens.append(("key", m.group(1)))
        elif m.group(2) is not None:
            tokens.append(("index", int(m.group(2))))
        else:
            pairs = tuple(tuple(p.split("=", 1)) for p in m.group(3).split(","))
            tokens.append(("select", pairs))
        pos = m.end()
    if not tokens:
        raise ValueError(f"empty path: {expr!r}")
    if is_len:
        tokens.append(("len", None))
    return tokens


def check_truth(truth: dict, board_id: str, policy: dict) -> list[Problem]:
    s = board_id
    out = []
    for key in sorted(set(truth) - TRUTH_KEYS):
        out.append(Problem(s, "truth_unknown_key", key))
    if truth.get("schema_version") != 1:
        out.append(Problem(s, "truth_schema", "schema_version must be 1"))
    if truth.get("board") != board_id:
        out.append(Problem(s, "truth_board", "board must equal the board id"))
    if truth.get("expected_status") not in ("ok", "blocked"):
        out.append(Problem(s, "truth_expected_status", "expected_status must be 'ok' or 'blocked'"))
    if "unrecognized_ok" in truth and not _is_str_list(truth["unrecognized_ok"]):
        out.append(Problem(s, "truth_type", "unrecognized_ok must be a list of strings"))
    facts = truth.get("facts", [])
    if not isinstance(facts, list) or not all(isinstance(f, dict) for f in facts):
        return out + [Problem(s, "truth_type", "facts must be an array of tables")]
    if len(facts) < policy["min_truth_facts"]:
        out.append(Problem(s, "truth_too_few_facts", f"{len(facts)} < {policy['min_truth_facts']}"))
    names: set[str] = set()
    for i, f in enumerate(facts):
        label = f"facts[{i}]"
        for key in sorted(set(f) - FACT_KEYS):
            out.append(Problem(s, "truth_unknown_key", f"{label}: {key}"))
        for key in ("name", "command", "path", "op", "expect"):
            if key not in f:
                out.append(Problem(s, "truth_missing_key", f"{label}: {key}"))
        name = f.get("name")
        if not isinstance(name, str) or not FACT_NAME_RE.match(name) or name in names:
            out.append(Problem(s, "truth_bad_name", f"{label}: name must match [a-z0-9_]+ and be unique"))
        else:
            names.add(name)
        if f.get("command") not in COMMANDS:
            out.append(Problem(s, "truth_bad_command", f"{label}: command must be one of {', '.join(COMMANDS)}"))
        op = f.get("op")
        if op not in FACT_OPS:
            out.append(Problem(s, "truth_bad_op", f"{label}: op must be one of {', '.join(FACT_OPS)}"))
        expect = f.get("expect")
        if op == "approx":
            if not _is_number(expect):
                out.append(Problem(s, "truth_bad_expect", f"{label}: approx needs a numeric expect"))
            if "abs_tol" not in f and "rel_tol" not in f:
                out.append(Problem(s, "truth_bad_expect", f"{label}: approx needs abs_tol and/or rel_tol"))
        if op == "in" and not isinstance(expect, list):
            out.append(Problem(s, "truth_bad_expect", f"{label}: in needs a list expect"))
        for key in ("abs_tol", "rel_tol"):
            if key in f and (not _is_number(f[key]) or f[key] < 0):
                out.append(Problem(s, "truth_bad_expect", f"{label}: {key} must be a non-negative number"))
        if "path" in f:
            try:
                parse_path(f["path"])
            except ValueError as exc:
                out.append(Problem(s, "truth_bad_path", f"{label}: {exc}"))
        source = f.get("source")
        if not isinstance(source, str) or not source.strip():
            out.append(Problem(s, "truth_missing_source", f"{label}: source is required"))
        elif "copperlens" in source.lower():
            out.append(Problem(s, "truth_source_cites_copperlens", f"{label}: facts must be derived independently"))
        if "xfail" in f and (not isinstance(f["xfail"], str) or not f["xfail"].strip()):
            out.append(Problem(s, "truth_bad_xfail", f"{label}: xfail must be a non-empty reason string"))
    return out


# ---------------------------------------------------------------- verify


def check_board(board_dir: Path, policy: dict) -> tuple[list[Problem], dict | None]:
    """All checks for one board directory. Returns problems and the parsed meta (or None)."""
    scope = board_dir.name
    out = check_board_dir(board_dir, policy)
    if board_dir.is_symlink() or not board_dir.is_dir():
        return out, None

    def regular(name: str) -> Path | None:
        p = board_dir / name
        return p if p.is_file() and not p.is_symlink() else None

    zip_path = regular("board.zip")
    zip_sha = None
    members: dict[str, str | None] = {}
    if zip_path is not None:
        zip_sha = sha256_file(zip_path)
        zprobs, members = check_zip(zip_path, policy, scope)
        out += zprobs
    keywords = policy["forbidden_keywords"]
    meta = None
    for name in ("meta.toml", "truth.toml", "LICENSE", "NOTICE"):
        p = regular(name)
        if p is None:
            continue
        data = p.read_bytes()
        out += scan_pii(data, name, scope)
        if name.endswith(".toml"):
            out += scan_keywords(data, name, keywords, scope)
    meta_path = regular("meta.toml")
    if meta_path is not None:
        try:
            meta = load_toml(meta_path)
        except tomllib.TOMLDecodeError as exc:
            out.append(Problem(scope, "meta_invalid", str(exc)))
    if meta is not None:
        mprobs = check_meta(meta, scope, policy, zip_sha)
        out += mprobs
        if not any(p.code in ("meta_missing_key", "meta_type") for p in mprobs):
            notice = regular("NOTICE")
            out += check_notice(meta, notice.read_bytes() if notice else None, policy, scope)
            if zip_path is not None:
                out += check_files_table(meta, members, scope)
            out += check_provenance(meta, scope)
        else:
            meta = None
    truth_path = regular("truth.toml")
    if truth_path is not None:
        try:
            out += check_truth(load_toml(truth_path), scope, policy)
        except tomllib.TOMLDecodeError as exc:
            out.append(Problem(scope, "truth_invalid", str(exc)))
    return out, meta


def check_coverage(metas: dict[str, dict], policy: dict) -> list[Problem]:
    out = []
    for cat in policy["categories"]:
        n = sum(1 for m in metas.values() if m.get("category") == cat)
        if n < policy["min_boards_per_category"]:
            out.append(Problem("coverage", "coverage_category", f"{cat}: {n} < {policy['min_boards_per_category']}"))
    if len(metas) < policy["min_boards_total"]:
        out.append(Problem("coverage", "coverage_total", f"{len(metas)} < {policy['min_boards_total']}"))
    return out


def verify_corpus(corpus: Path, board_ids: list[str] | None) -> tuple[int, list[Problem]]:
    manifest = load_manifest(corpus)
    problems = check_policy(manifest)
    if problems:
        return 0, problems
    problems = check_manifest(manifest)
    policy = manifest["policy"]
    boards_dir = corpus / "boards"
    entries = {b["id"]: b for b in manifest.get("boards", []) if isinstance(b, dict) and isinstance(b.get("id"), str)}
    if board_ids is None:
        dirs = []
        if boards_dir.is_dir():
            for e in sorted(os.scandir(boards_dir), key=lambda e: e.name):
                if e.is_dir(follow_symlinks=False):
                    dirs.append(e.name)
                else:
                    problems.append(Problem("boards", "board_unexpected_file", e.name))
        for bid in dirs:
            if bid not in entries:
                problems.append(Problem(bid, "board_not_in_manifest", "directory has no [[boards]] entry"))
        for bid in sorted(set(entries) - set(dirs)):
            problems.append(Problem(bid, "board_missing", f"[[boards]] entry without boards/{bid}/"))
    else:
        dirs = []
        for bid in board_ids:
            if (boards_dir / bid).is_dir() and not (boards_dir / bid).is_symlink():
                dirs.append(bid)
            else:
                problems.append(Problem(bid, "board_missing", f"boards/{bid}/ not found"))
    metas: dict[str, dict] = {}
    for bid in dirs:
        bprobs, meta = check_board(boards_dir / bid, policy)
        problems += bprobs
        if meta is None:
            continue
        metas[bid] = meta
        entry = entries.get(bid)
        if entry is not None:
            if entry.get("category") != meta.get("category"):
                problems.append(Problem(bid, "manifest_category_mismatch", "manifest category != meta.category"))
            if entry.get("eda") != meta.get("eda"):
                problems.append(Problem(bid, "manifest_eda_mismatch", "manifest eda != meta.eda"))
    if board_ids is None:
        problems += check_coverage(metas, policy)
    return len(dirs), problems


def cmd_verify(args: argparse.Namespace) -> int:
    corpus = args.corpus.resolve()
    ids = [x for x in args.boards.split(",") if x] if args.boards else None
    try:
        n, problems = verify_corpus(corpus, ids)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    problems = sorted(problems, key=lambda p: (p.scope, p.code, p.detail))
    if args.json:
        doc = {
            "ok": not problems,
            "boards": n,
            "problems": [{"scope": p.scope, "code": p.code, "detail": p.detail} for p in problems],
        }
        print(json.dumps(doc))
    else:
        for p in problems:
            print(f"FAIL {p.scope} {p.code}: {p.detail}")
        print(f"verify: {n} boards, {len(problems)} problems")
    return 1 if problems else 0


# ---------------------------------------------------------------- pack


def deterministic_zip(src: Path, out: Path) -> list[tuple[str, str]]:
    """Zip every regular file below src deterministically. Returns [(member, sha256)]."""
    files: list[tuple[str, Path]] = []
    pending = [src]
    while pending:
        with os.scandir(pending.pop()) as it:
            for entry in it:
                p = Path(entry.path)
                rel = p.relative_to(src).as_posix()
                if entry.is_symlink():
                    raise UsageError(f"symlink not allowed: {rel}")
                if entry.is_dir():
                    pending.append(p)
                elif entry.is_file():
                    files.append((rel, p))
                else:
                    raise UsageError(f"not a regular file: {rel}")
    if not files:
        raise UsageError("source directory has no files")
    files.sort(key=lambda x: x[0])
    result = []
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for rel, p in files:
            data = p.read_bytes()
            info = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o100644 << 16
            info.create_system = 3
            zf.writestr(info, data, compresslevel=9)
            result.append((rel, sha256_bytes(data)))
    out.write_bytes(buf.getvalue())
    return result


def cmd_pack(args: argparse.Namespace) -> int:
    src = Path(args.src).resolve()
    out = Path(args.out).resolve()
    if not src.is_dir():
        print(f"error: --src is not a directory: {args.src}", file=sys.stderr)
        return 2
    if out.exists() and not args.force:
        print(f"error: --out exists (use --force): {args.out}", file=sys.stderr)
        return 2
    if out == src or src in out.parents:
        print("error: --out must not be inside --src", file=sys.stderr)
        return 2
    out.parent.mkdir(parents=True, exist_ok=True)
    try:
        listing = deterministic_zip(src, out)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for member, sha in listing:
        print(f"{sha}  {member}")
    print(f"board.zip sha256: {sha256_file(out)}")
    return 0


# ---------------------------------------------------------------- run (L1 + L2)

MISSING = object()
KILL_SIGNAL = getattr(signal, "SIGKILL", signal.SIGTERM)


@dataclass
class Measured:
    exit_code: int
    wall_ms: float
    rss_kib: int | None
    stdout: bytes
    stderr: bytes
    timed_out: bool
    floor_kib: int | None = None  # peak RSS of the spawning helper (Linux VmHWM): bounds what the child inherits


def resolve_bin(arg: str | None) -> Path:
    """Absolute path of the copperlens binary (--bin, else PATH). Children run in temp cwds."""
    if arg:
        p = Path(arg)
        if p.is_file() and os.access(p, os.X_OK):
            return p.resolve()
        raise UsageError(f"copperlens not found (use --bin or PATH): --bin {arg} is not an executable file")
    found = shutil.which("copperlens")
    if found:
        return Path(found).resolve()
    raise UsageError("copperlens not found (use --bin or PATH)")


# Run by a fresh interpreter (`python -I -S -c MEASURE_HELPER <report_fd> <argv...>`): spawns argv, reaps it
# with wait4 and writes "<exit_code> <ru_maxrss> <floor_kib|-1> <wall_ns>" to report_fd.
# Why a helper: on Linux a child's ru_maxrss includes the RSS high-water of the image it replaced at exec,
# and with posix_spawn/vfork that is the spawning process. Spawned from this long-lived runner, every
# measurement would read at least the runner's own peak. The helper is small and fresh for every spawn,
# so the floor is constant and its own peak (VmHWM, read right before the spawn) is reported with it.
MEASURE_HELPER = r"""
import os, sys, time
fd = int(sys.argv[1])
argv = sys.argv[2:]
os.set_inheritable(fd, False)
floor = -1
try:
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("VmHWM:"):
                floor = int(line.split()[1])
except (OSError, ValueError, IndexError):
    pass
t0 = time.perf_counter_ns()
try:
    pid = os.posix_spawn(argv[0], argv, os.environ)
except OSError as exc:
    sys.stderr.write(f"corpus_runner: cannot spawn {argv[0]}: {exc}\n")
    sys.exit(127)
_, status, ru = os.wait4(pid, 0)
wall = time.perf_counter_ns() - t0
os.write(fd, f"{os.waitstatus_to_exitcode(status)} {ru.ru_maxrss} {floor} {wall}".encode())
"""
READER_GRACE_S = 5.0


@dataclass
class Spawned:
    """Helper report for one spawn (None fields: not reported, e.g. the helper was killed)."""
    exit_code: int | None = None
    rss_kib: int | None = None
    floor_kib: int | None = None
    wall_ms: float | None = None


def parse_helper_report(data: bytes) -> Spawned:
    try:
        code, maxrss, floor, wall_ns = (int(x) for x in data.split())
    except ValueError:
        return Spawned()
    rss = maxrss // 1024 if sys.platform == "darwin" else maxrss
    return Spawned(code, rss, floor if floor >= 0 else None, wall_ns / 1e6)


def spawn_measured(argv: list[str], cwd: Path, timeout_s: float) -> Measured:
    """Run argv (argv[0] absolute) in cwd; measure wall time and this child's peak RSS.

    POSIX: argv runs under MEASURE_HELPER in a new session (process group). On timeout the whole
    group is killed, and pipes held open past the timeout by leftover processes do not block us.
    The helper is reaped only by os.wait4 after waitid(WNOWAIT): never reap it earlier with
    Popen.wait()/communicate()/kill() (they waitpid), so the pid cannot be reused while the timer
    may still signal its group.
    """
    if not (hasattr(os, "wait4") and hasattr(os, "posix_spawn") and hasattr(os, "killpg")):
        return _spawn_plain(argv, cwd, timeout_s)
    deadline = time.monotonic() + timeout_s
    t0 = time.perf_counter_ns()
    report_r, report_w = os.pipe()
    try:
        p = subprocess.Popen(
            [sys.executable, "-I", "-S", "-c", MEASURE_HELPER, str(report_w), *argv],
            cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            pass_fds=(report_w,), start_new_session=True,
        )
    except BaseException:
        os.close(report_r)
        raise
    finally:
        os.close(report_w)
    captured: dict[str, bytes] = {"out": b"", "err": b""}

    def drain(stream, key: str) -> None:
        captured[key] = stream.read()

    readers = [
        threading.Thread(target=drain, args=(p.stdout, "out"), daemon=True),
        threading.Thread(target=drain, args=(p.stderr, "err"), daemon=True),
    ]
    for t in readers:
        t.start()
    lock = threading.Lock()
    exited = threading.Event()
    timed_out = threading.Event()

    def kill_group() -> None:
        try:
            os.killpg(p.pid, KILL_SIGNAL)
        except ProcessLookupError:
            pass  # group already gone

    def on_timeout() -> None:
        with lock:
            if exited.is_set():
                return
            timed_out.set()
            kill_group()

    timer = threading.Timer(timeout_s, on_timeout)
    timer.daemon = True
    timer.start()
    try:
        if hasattr(os, "waitid"):
            # Wait for exit without reaping: the pid (and so the process group id) stays valid until wait4.
            os.waitid(os.P_PID, p.pid, os.WEXITED | os.WNOWAIT)
        with lock:
            exited.set()
        _, status, _ = os.wait4(p.pid, 0)
    finally:
        timer.cancel()
    parent_wall_ms = (time.perf_counter_ns() - t0) / 1e6
    p.returncode = os.waitstatus_to_exitcode(status)  # tell Popen the helper is gone
    with os.fdopen(report_r, "rb") as report:
        rep = parse_helper_report(report.read())
    for t in readers:
        t.join(max(0.0, deadline - time.monotonic()))
    if any(t.is_alive() for t in readers):
        # Leftover processes of the group still hold stdout/stderr past the timeout.
        timed_out.set()
        kill_group()
        for t in readers:
            t.join(READER_GRACE_S)
    for t, stream in zip(readers, (p.stdout, p.stderr)):
        if not t.is_alive():  # closing a stream another thread is blocked reading would block too
            stream.close()
    exit_code = rep.exit_code if rep.exit_code is not None else p.returncode
    wall_ms = rep.wall_ms if rep.wall_ms is not None else parent_wall_ms
    return Measured(exit_code, wall_ms, rep.rss_kib, captured["out"], captured["err"], timed_out.is_set(),
                    rep.floor_kib)


def _spawn_plain(argv: list[str], cwd: Path, timeout_s: float) -> Measured:
    """Platforms without wait4/posix_spawn/killpg (Windows): no RSS."""
    t0 = time.perf_counter_ns()
    try:
        r = subprocess.run(argv, cwd=cwd, stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout_s)
    except subprocess.TimeoutExpired as exc:
        return Measured(-1, (time.perf_counter_ns() - t0) / 1e6, None, exc.stdout or b"", exc.stderr or b"", True)
    return Measured(r.returncode, (time.perf_counter_ns() - t0) / 1e6, None, r.stdout, r.stderr, False)


def probe_rss_floor() -> tuple[int | None, str]:
    """Peak RSS reported for a trivial program spawned the same way as copperlens (the measurement floor)."""
    probe = shutil.which("true")
    argv, name = ([probe], "true") if probe else ([sys.executable, "-I", "-S", "-c", "pass"], "python -c pass")
    with tempfile.TemporaryDirectory(prefix="corpus-run-") as tmp:
        m = spawn_measured(argv, Path(tmp), 60)
    return m.rss_kib, name


def command_argv(bin_path: Path, command: str, board_zip: Path, profile: str, dpi: int) -> list[str]:
    b, z = str(bin_path), str(board_zip)
    if command == "inspect":
        return [b, "inspect", z, "--json"]
    if command == "measure":
        return [b, "measure", z, "--json"]
    if command == "audit":
        return [b, "audit", z, "--profile", profile, "--json"]
    if command == "render":
        return [b, "render", z, "--out", "render.png", "--dpi", str(dpi), "--json"]
    raise ValueError(command)


def _get(doc: object, *keys: str) -> object:
    for k in keys:
        if not isinstance(doc, dict):
            return None
        doc = doc.get(k)
    return doc


def l1_failures(command: str, reps: list[dict], docs: list[dict | None], truth: dict) -> list[str]:
    out: list[str] = []

    def add(code: str) -> None:
        if code not in out:
            out.append(code)

    for rep in reps:
        if rep["timed_out"]:
            add("timeout")
        elif rep["exit_code"] == 101:
            add("panic")
        elif rep["exit_code"] != 0:
            add("exit_nonzero")
    for doc in docs:
        if doc is None:
            add("json_invalid")
        elif doc.get("ok") is not True:
            add("not_ok")
    if len({r["stdout_sha256"] for r in reps}) > 1:
        add("nondeterministic_stdout")
    if command == "render":
        if len({r["image_sha256"] for r in reps}) > 1:
            add("nondeterministic_image")
        for rep, doc in zip(reps, docs):
            if doc is None or doc.get("ok") is not True:
                continue  # already json_invalid / not_ok; a failed render writes no image
            sha = _get(doc, "data", "sha256")
            if rep["image_sha256"] is None:
                add("no_image")
            if not (isinstance(sha, str) and SHA256_RE.match(sha)):
                add("image_sha_missing")
            elif sha != rep["image_sha256"]:
                add("image_sha_mismatch")
    doc = docs[0] if docs else None
    if command == "inspect" and isinstance(doc, dict) and doc.get("ok") is True:
        files = _get(doc, "data", "files") or []
        allowed = set(truth.get("unrecognized_ok", []))
        if not files:
            add("no_files")
        if any(isinstance(f, dict) and f.get("format") is None and f.get("path") not in allowed for f in files):
            add("unrecognized_file")
        layers = _get(doc, "data", "board", "copper_layer_count")
        if not isinstance(layers, int) or layers < 1:
            add("no_copper")
        # expected_status is the board-level inspect status. measure/audit/render may block single
        # layers or checks on a recognized board, so their status is a metric, not an L1 criterion.
        status, expected = doc.get("status"), truth.get("expected_status")
        if status == "blocked" and expected == "ok":
            add("unexpected_blocked")
        elif status == "ok" and expected == "blocked":
            add("unexpected_ok")
    return out


def extract_metrics(command: str, doc: dict) -> dict:
    diags = doc.get("diagnostics")
    m: dict[str, object] = {
        "status": doc.get("status"),
        "diagnostics_count": len(diags) if isinstance(diags, list) else None,
    }
    if command == "inspect":
        board = _get(doc, "data", "board")
        files = _get(doc, "data", "files")
        m["copper_layer_count"] = _get(board, "copper_layer_count")
        m["outline_width_nm"] = _get(board, "outline", "width_nm")
        m["outline_height_nm"] = _get(board, "outline", "height_nm")
        m["total_hits"] = _get(board, "holes", "total_hits")
        m["total_slots"] = _get(board, "holes", "total_slots")
        m["files_count"] = len(files) if isinstance(files, list) else None
    elif command == "measure":
        areas = [_get(layer, "copper_area", "area_mm2") for layer in (_get(doc, "data", "layers") or [])]
        areas = [a for a in areas if isinstance(a, dict)]
        values = [a["value"] for a in areas if _is_number(a.get("value"))]
        m["copper_area_mm2_sum"] = round(sum(values), 6) if values else None
        m["non_certified_count"] = sum(1 for a in areas if a.get("bound_kind") != "certified")
    elif command == "audit":
        checks = [c for c in (_get(doc, "data", "checks") or []) if isinstance(c, dict)]
        for verdict in ("fail", "uncertain", "blocked"):
            m[f"checks_{verdict}"] = sum(1 for c in checks if c.get("verdict") == verdict)
    elif command == "render":
        m["width_px"] = _get(doc, "data", "width_px")
        m["height_px"] = _get(doc, "data", "height_px")
    return m


def resolve_path(doc: object, expr: str) -> object:
    """Evaluate a truth path (see parse_path); returns MISSING when any step fails."""
    try:
        tokens = parse_path(expr)
    except ValueError:
        return MISSING
    cur = doc
    for kind, arg in tokens:
        if kind == "key":
            if not isinstance(cur, dict) or arg not in cur:
                return MISSING
            cur = cur[arg]
        elif kind == "index":
            if not isinstance(cur, list) or arg >= len(cur):
                return MISSING
            cur = cur[arg]
        elif kind == "select":
            if not isinstance(cur, list):
                return MISSING
            cur = next(
                (x for x in cur if isinstance(x, dict) and all(k in x and str(x[k]) == v for k, v in arg)),
                MISSING,
            )
            if cur is MISSING:
                return MISSING
        else:  # len
            if not isinstance(cur, (list, dict, str)):
                return MISSING
            cur = len(cur)
    return cur


def eval_fact(fact: dict, docs: dict[str, dict | None]) -> dict:
    doc = docs.get(fact["command"])
    actual = MISSING if doc is None else resolve_path(doc, fact["path"])
    expect, op = fact["expect"], fact["op"]
    ok = False
    if actual is not MISSING:
        if op == "eq":
            ok = actual == expect
        elif op == "approx":
            tol = max(fact.get("abs_tol", 0), fact.get("rel_tol", 0) * abs(expect))
            ok = _is_number(actual) and abs(actual - expect) <= tol
        elif op == "in":
            ok = actual in expect
    result = "pass" if ok else "fail"
    xfail = fact.get("xfail")
    if xfail:
        result = "xpass" if ok else "xfail"
    return {
        "name": fact["name"],
        "command": fact["command"],
        "path": fact["path"],
        "op": op,
        "expect": expect,
        "actual": None if actual is MISSING else actual,
        "result": result,
        "xfail": xfail,
    }


def scrub(text: str, roots: list[tuple[str, str]]) -> str:
    """Replace machine-specific root paths with placeholders, longest first."""
    for root, placeholder in sorted(roots, key=lambda r: len(r[0]), reverse=True):
        if root and root != os.sep:
            text = text.replace(root, placeholder)
    return text


def parse_doc(stdout: bytes) -> dict | None:
    try:
        doc = json.loads(stdout)
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def l1_view(doc: dict | None) -> dict | None:
    """The fields of a repeated rep's document that L1 compares (the full document is not kept)."""
    if doc is None:
        return None
    return {"ok": doc.get("ok"), "status": doc.get("status"), "data": {"sha256": _get(doc, "data", "sha256")}}


def run_board_command(bin_path: Path, command: str, board_id: str, board_zip: Path, profile: str, dpi: int,
                      repeat: int, timeout_s: float, truth: dict,
                      floor_kib: int | None) -> tuple[dict, bytes, dict | None]:
    """Run one command `repeat` times, each in a fresh temp cwd. Returns (entry, first stdout, first doc).

    Only the first rep's document is kept whole; later reps keep hashes and l1_view().
    A rep's RSS floor is the larger of the startup probe (floor_kib) and the helper's own peak.
    """
    argv = command_argv(bin_path, command, board_zip, profile, dpi)
    reps: list[dict] = []
    docs: list[dict | None] = []
    first_stdout = b""
    first_stderr = b""
    for i in range(repeat):
        with tempfile.TemporaryDirectory(prefix="corpus-run-") as tmp:
            m = spawn_measured(argv, Path(tmp), timeout_s)
            image = Path(tmp) / "render.png"
            image_sha = sha256_file(image) if command == "render" and image.is_file() else None
        floors = [f for f in (floor_kib, m.floor_kib) if f is not None]
        rep_floor = max(floors) if floors else None
        stdout_sha = sha256_bytes(m.stdout)
        reps.append({
            "exit_code": m.exit_code,
            "timed_out": m.timed_out,
            "wall_ms": round(m.wall_ms, 3),
            "rss_kib": m.rss_kib,
            "rss_floor_kib": rep_floor,
            "floor_limited": m.rss_kib is not None and rep_floor is not None and m.rss_kib <= rep_floor * 1.05,
            "stdout_sha256": stdout_sha,
            "image_sha256": image_sha,
        })
        if i == 0:
            first_stdout, first_stderr = m.stdout, m.stderr
            docs.append(parse_doc(m.stdout))
        elif stdout_sha == reps[0]["stdout_sha256"]:
            docs.append(docs[0])  # identical bytes, identical document
        else:
            docs.append(l1_view(parse_doc(m.stdout)))
        if m.timed_out:
            break  # do not spend another full timeout on the same command
    failures = l1_failures(command, reps, docs, truth)
    rss = [r["rss_kib"] for r in reps if r["rss_kib"] is not None]
    entry = {
        "argv": [bin_path.name, command, f"boards/{board_id}/board.zip", *argv[3:]],
        "l1": "fail" if failures else "pass",
        "l1_failures": failures,
        "reps": reps,
        "wall_ms": round(statistics.median(r["wall_ms"] for r in reps), 3),
        "rss_kib": int(statistics.median(rss)) if rss else None,
        "floor_limited": any(r["floor_limited"] for r in reps),
        "metrics": extract_metrics(command, docs[0]) if docs and docs[0] is not None else {},
        "stderr_tail": first_stderr.decode("utf-8", errors="replace").splitlines()[:2],
    }
    return entry, first_stdout, (docs[0] if docs else None)


def _git_head(corpus: Path) -> str | None:
    git = shutil.which("git")
    if not git:
        return None
    try:
        r = subprocess.run([git, "-C", str(corpus), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    head = r.stdout.strip()
    return head if r.returncode == 0 and COMMIT_RE.match(head) else None


def load_run_truths(corpus: Path, board_ids: list[str], manifest: dict) -> tuple[dict[str, dict], list[Problem]]:
    """Parse and check every selected truth.toml before anything is spawned (verify's check_truth rules)."""
    policy = manifest.get("policy")
    min_facts = policy.get("min_truth_facts", 0) if isinstance(policy, dict) else 0
    rules = {"min_truth_facts": min_facts if _is_int(min_facts) else 0}
    truths: dict[str, dict] = {}
    problems: list[Problem] = []
    for bid in board_ids:
        path = corpus / "boards" / bid / "truth.toml"
        if not path.is_file():
            truths[bid] = {}  # no facts: L2 = none
            continue
        try:
            truth = load_toml(path)
        except (OSError, tomllib.TOMLDecodeError) as exc:
            problems.append(Problem(bid, "truth_invalid", str(exc)))
            continue
        problems += check_truth(truth, bid, rules)
        truths[bid] = truth
    return truths, problems


def results_doc(meta: dict, boards: dict[str, dict], planned: list[str]) -> dict:
    not_run = [b for b in planned if b not in boards]
    summary = {
        "boards": len(boards),
        "l1_fail": [b for b, v in boards.items() if v["l1"] == "fail"],
        "l2_fail": [b for b, v in boards.items() if v["l2"] == "fail"],
        "xfail": sum(1 for v in boards.values() for f in v["facts"] if f["result"] == "xfail"),
        "xpass": [f"{b}/{f['name']}" for b, v in boards.items() for f in v["facts"] if f["result"] == "xpass"],
        "not_run": not_run,
    }
    return {"_meta": {**meta, "complete": not not_run}, "boards": boards, "summary": summary}


def write_results(out: Path, results: dict, roots: list[tuple[str, str]]) -> None:
    """Write <out>/results.json atomically, so a killed run leaves the last complete board set."""
    out.mkdir(parents=True, exist_ok=True)
    tmp = out / "results.json.tmp"
    tmp.write_text(scrub(json.dumps(results, indent=1, sort_keys=False), roots) + "\n")
    os.replace(tmp, out / "results.json")


def cmd_run(args: argparse.Namespace) -> int:
    try:
        bin_path = resolve_bin(args.bin)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    corpus = args.corpus.resolve()
    out = Path(args.out).resolve()
    try:
        ver = subprocess.run([str(bin_path), "--version"], capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"error: cannot run copperlens --version: {exc}", file=sys.stderr)
        return 2
    if ver.returncode != 0:
        print("error: copperlens --version failed", file=sys.stderr)
        return 2
    version = ver.stdout.decode("utf-8", errors="replace").strip()
    try:
        manifest = load_manifest(corpus)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    run_cfg = manifest.get("run", {})
    repeat = args.repeat if args.repeat is not None else run_cfg.get("repeat", 3)
    timeout_s = args.timeout if args.timeout is not None else run_cfg.get("timeout_s", 600)
    if not _is_int(repeat) or repeat < 2:
        print("error: --repeat must be >= 2 (determinism needs two runs)", file=sys.stderr)
        return 2
    if not _is_number(timeout_s) or timeout_s <= 0:
        print("error: --timeout must be > 0", file=sys.stderr)
        return 2
    entries = {b["id"]: b for b in manifest.get("boards", []) if isinstance(b, dict) and isinstance(b.get("id"), str)}
    if args.boards:
        wanted = [x for x in args.boards.split(",") if x]
        unknown = [x for x in wanted if x not in entries]
        if unknown:
            print(f"error: unknown board id(s): {', '.join(unknown)}", file=sys.stderr)
            return 2
        entries = {k: entries[k] for k in wanted}
    truths, problems = load_run_truths(corpus, sorted(entries), manifest)
    if problems:
        for prob in problems:
            print(f"error: boards/{prob.scope}/truth.toml: {prob.code}: {prob.detail}", file=sys.stderr)
        print(f"error: {len(problems)} truth.toml problem(s); run verify", file=sys.stderr)
        return 2
    profile_default = run_cfg.get("audit_profile", "jlcpcb")
    dpi = run_cfg.get("render_dpi", 600)
    floor, floor_probe = probe_rss_floor()
    roots = [(str(corpus), "<corpus>"), (str(bin_path.parent), "<bin>"),
             (tempfile.gettempdir(), "<tmp>"), (str(Path.home()), "<home>")]
    meta = {
        "schema": "corpus-results/1",
        "runner_version": RUNNER_VERSION,
        "copperlens_version": version,
        "bin_name": bin_path.name,
        "bin_sha256": sha256_file(bin_path),
        "python": platform.python_version(),
        "platform": f"{sys.platform}-{platform.machine()}",
        "rss_floor_kib": floor,
        "rss_floor_probe": floor_probe,
        "repeat": repeat,
        "corpus_commit": _git_head(corpus),
    }
    boards: dict[str, dict] = {}
    try:
        for bid in sorted(entries):
            board_zip = corpus / "boards" / bid / "board.zip"
            truth = truths[bid]
            profile = entries[bid].get("audit_profile", profile_default)
            commands: dict[str, dict] = {}
            docs: dict[str, dict | None] = {}
            for command in COMMANDS:
                entry, raw, docs[command] = run_board_command(
                    bin_path, command, bid, board_zip, profile, dpi, repeat, timeout_s, truth, floor
                )
                raw_path = out / "raw" / bid / f"{command}.json"
                raw_path.parent.mkdir(parents=True, exist_ok=True)
                raw_path.write_text(scrub(raw.decode("utf-8", errors="replace"), roots))
                commands[command] = entry
            facts = [eval_fact(f, docs) for f in truth.get("facts", [])]
            l1 = "fail" if any(c["l1"] == "fail" for c in commands.values()) else "pass"
            l2 = "none" if not facts else ("fail" if any(f["result"] == "fail" for f in facts) else "pass")
            boards[bid] = {"l1": l1, "l2": l2, "commands": commands, "facts": facts}
            write_results(out, results_doc(meta, boards, sorted(entries)), roots)
    finally:
        # Also on an exception or Ctrl-C: keep what finished (_meta.complete = false).
        results = results_doc(meta, boards, sorted(entries))
        write_results(out, results, roots)
    summary = results["summary"]
    print("| board | inspect | measure | audit | render | L2 |")
    print("|---|---|---|---|---|---|")
    for bid, b in boards.items():
        cells = []
        for command in COMMANDS:
            c = b["commands"][command]
            cells.append(c["l1"] if c["l1"] == "pass" else "fail: " + ",".join(c["l1_failures"]))
        print(f"| {bid} | {' | '.join(cells)} | {b['l2']} |")
    print(
        f"run: {summary['boards']} boards, L1 fail {len(summary['l1_fail'])}, L2 fail {len(summary['l2_fail'])}, "
        f"xfail {summary['xfail']}, xpass {len(summary['xpass'])}"
    )
    return 1 if summary["l1_fail"] or summary["l2_fail"] else 0


# ---------------------------------------------------------------- diff (L3)


def drift(base: float, cur: float) -> float:
    if base == 0 and cur == 0:
        return 0.0
    if base == 0:
        return math.inf
    return abs(cur - base) / abs(base)


def _format_delta(base: float, cur: float) -> str:
    if base == 0:
        return "0.0%" if cur == 0 else "inf"
    pct = (cur - base) / abs(base) * 100
    if round(pct, 1) == 0:
        return "0.0%"
    return f"{pct:+.1f}%"


def diff_rows(base: dict, cur: dict, threshold: float) -> list[dict]:
    rows = []
    for bid in sorted(set(base["boards"]) & set(cur["boards"])):
        bc, cc = base["boards"][bid]["commands"], cur["boards"][bid]["commands"]
        for command in [c for c in COMMANDS if c in bc and c in cc]:
            b, c = bc[command], cc[command]
            pairs: list[tuple[str, object, object, bool]] = [("wall_ms", b.get("wall_ms"), c.get("wall_ms"), True)]
            if not (b.get("floor_limited") or c.get("floor_limited")):
                pairs.append(("rss_kib", b.get("rss_kib"), c.get("rss_kib"), False))
            bm, cm = b.get("metrics", {}), c.get("metrics", {})
            for key in [k for k in bm if k in cm]:
                pairs.append((key, bm[key], cm[key], False))
            for metric, bv, cv, advisory in pairs:
                if not (_is_number(bv) and _is_number(cv)):
                    continue
                d = drift(bv, cv)
                flag = ""
                if d > threshold:
                    flag = "**DRIFT** (advisory)" if advisory else "**DRIFT**"
                rows.append({"board": bid, "command": command, "metric": metric, "base": bv, "cur": cv,
                             "delta": _format_delta(bv, cv), "flag": flag, "advisory": advisory})
    return rows


def _status_changes(base: dict, cur: dict) -> list[str]:
    lines = []
    bb, cb = base["boards"], cur["boards"]
    for bid in sorted(set(cb) - set(bb)):
        lines.append(f"- added board `{bid}`")
    for bid in sorted(set(bb) - set(cb)):
        lines.append(f"- removed board `{bid}`")
    for bid in sorted(set(bb) & set(cb)):
        for level in ("l1", "l2"):
            if bb[bid].get(level) != cb[bid].get(level):
                lines.append(f"- `{bid}` {level.upper()}: {bb[bid].get(level)} -> {cb[bid].get(level)}")
        for command in COMMANDS:
            b = bb[bid]["commands"].get(command, {})
            c = cb[bid]["commands"].get(command, {})
            if b.get("l1_failures") != c.get("l1_failures"):
                lines.append(f"- `{bid}` {command} L1 failures: {b.get('l1_failures')} -> {c.get('l1_failures')}")
            bs, cs = b.get("metrics", {}).get("status"), c.get("metrics", {}).get("status")
            if bs != cs:
                lines.append(f"- `{bid}` {command} status: {bs} -> {cs}")
    return lines


def render_diff_markdown(base: dict, cur: dict, threshold: float) -> str:
    bm, cm = base["_meta"], cur["_meta"]
    lines = [
        "# copperlens corpus diff",
        "",
        f"- base: {bm.get('copperlens_version')} (runner {bm.get('runner_version')})",
        f"- cur: {cm.get('copperlens_version')} (runner {cm.get('runner_version')})",
        f"- threshold: {threshold * 100:g}%",
        "- wall_ms rows are advisory: shared-runner timing noise is about +-30% (cli-facts perf F8)",
        "",
        "## Status changes",
        "",
    ]
    changes = _status_changes(base, cur)
    lines += changes or ["none"]
    lines += ["", "## Metrics", "", "| board | command | metric | base | cur | delta% | flag |", "|---|---|---|---|---|---|---|"]
    for r in diff_rows(base, cur, threshold):
        lines.append(f"| {r['board']} | {r['command']} | {r['metric']} | {r['base']} | {r['cur']} | {r['delta']} | {r['flag']} |")
    return "\n".join(lines) + "\n"


def _load_results(path: str) -> dict:
    try:
        doc = json.loads(Path(path).read_text())
    except (OSError, ValueError) as exc:
        raise UsageError(f"cannot read {path}: {exc}") from exc
    if not isinstance(doc, dict) or _get(doc, "_meta", "schema") != "corpus-results/1" or not isinstance(doc.get("boards"), dict):
        raise UsageError(f"{path}: not a corpus-results/1 document")
    return doc


def cmd_diff(args: argparse.Namespace) -> int:
    try:
        base = _load_results(args.base)
        cur = _load_results(args.cur)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    threshold = args.threshold
    if threshold is None:
        threshold = 0.15
        try:
            value = load_manifest(args.corpus.resolve()).get("run", {}).get("drift_threshold")
            if _is_number(value):
                threshold = value
        except (UsageError, OSError):
            pass
    md = render_diff_markdown(base, cur, threshold)
    rows = diff_rows(base, cur, threshold)
    flagged = [r for r in rows if r["flag"]]
    advisory = [r for r in flagged if r["advisory"]]
    if args.out:
        out = Path(args.out).resolve()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(md)
        print(f"diff: {len(rows)} rows, {len(flagged)} drift flags ({len(advisory)} advisory)")
    else:
        print(md, end="")
    return 1 if args.fail_on_drift and len(flagged) > len(advisory) else 0


# ---------------------------------------------------------------- CLI


def common_parent() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--corpus", type=Path, default=default_corpus(), help="corpus root (default: parent of runner/)"
    )
    return common


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="corpus_runner.py", description="copperlens corpus runner")
    parser.add_argument("--version", action="version", version=f"corpus_runner {RUNNER_VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)
    common = common_parent()

    p = sub.add_parser("verify", parents=[common], help="static compliance checks (no copperlens needed)")
    p.add_argument("--boards", help="comma-separated board ids (skips manifest 1:1 and coverage checks)")
    p.add_argument("--json", action="store_true", help="print one JSON document")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("run", parents=[common], help="run copperlens over the corpus (L1 + L2)")
    p.add_argument("--bin", help="copperlens binary (default: copperlens on PATH)")
    p.add_argument("--boards", help="comma-separated board ids (default: all [[boards]])")
    p.add_argument("--out", default="corpus-results", help="output directory (default: ./corpus-results)")
    p.add_argument("--repeat", type=int, help="runs per command, >= 2 (default: manifest run.repeat)")
    p.add_argument("--timeout", type=float, help="seconds per invocation (default: manifest run.timeout_s)")
    p.set_defaults(func=cmd_run)

    p = sub.add_parser("diff", parents=[common], help="L3 Markdown diff of two results.json files")
    p.add_argument("base", help="baseline results.json")
    p.add_argument("cur", help="current results.json")
    p.add_argument("--threshold", type=float, help="relative drift threshold (default: manifest run.drift_threshold or 0.15)")
    p.add_argument("--out", help="write Markdown here instead of stdout")
    p.add_argument("--fail-on-drift", action="store_true", help="exit 1 on non-advisory drift")
    p.set_defaults(func=cmd_diff)

    p = sub.add_parser("pack", parents=[common], help="deterministic zip of a directory")
    p.add_argument("--src", required=True, help="directory to pack")
    p.add_argument("--out", required=True, help="output zip path")
    p.add_argument("--force", action="store_true", help="overwrite --out")
    p.set_defaults(func=cmd_pack)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())

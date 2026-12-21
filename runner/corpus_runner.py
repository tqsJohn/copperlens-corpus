#!/usr/bin/env python3
"""Corpus runner for copperlens-corpus: verify / pack.

Single file, Python 3.11+ standard library only.

  verify  static compliance gate (layout, licenses, provenance, zip safety, PII)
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
import re
import sys
import tomllib
import zipfile
from dataclasses import dataclass
from pathlib import Path

RUNNER_VERSION = "2.0.0"

BOARD_ID_RE = re.compile(
    r"^(kicad|eagle|altium|easyeda|diptrace|allegro|orcad|siemens|protel|circuitmaker|designspark)"
    r"-[a-z0-9][a-z0-9-]{1,40}$"
)
ALLOWED_FILES = frozenset({"board.zip", "meta.toml", "truth.toml", "LICENSE", "NOTICE"})
REQUIRED_FILES = ALLOWED_FILES - {"NOTICE"}
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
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
TRUTH_KEYS = frozenset({"schema_version", "board", "facts"})
FACT_KEYS = frozenset({"name", "expect", "source", "abs_tol", "rel_tol"})
FACT_VOCAB_KEYS = frozenset({"unit", "description"})
FACT_UNITS = frozenset({"count", "nm"})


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


def _is_finite_number(value: object) -> bool:
    return _is_number(value) and math.isfinite(value)


def check_policy(manifest: dict) -> list[Problem]:
    """Problems that make the policy unusable (verification stops on any)."""
    out: list[Problem] = []
    p = "manifest"
    if manifest.get("schema_version") != 1:
        out.append(Problem(p, "manifest_schema", "schema_version must be 1"))
    policy = manifest.get("policy")
    if not isinstance(policy, dict):
        return out + [Problem(p, "manifest_missing_key", "[policy]")]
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
    facts = manifest.get("facts")
    if facts is None:
        out.append(Problem(p, "manifest_missing_key", "[facts]"))
    elif not isinstance(facts, dict):
        out.append(Problem(p, "manifest_type", "[facts] must be a table of fact tables"))
    else:
        for name, entry in sorted(facts.items()):
            if not FACT_NAME_RE.fullmatch(name):
                out.append(Problem(p, "manifest_facts", f"facts.{name}: name must match [a-z0-9_]+"))
            if (not isinstance(entry, dict) or set(entry) != FACT_VOCAB_KEYS
                    or not all(isinstance(v, str) and v.strip() for v in entry.values())):
                out.append(Problem(p, "manifest_facts",
                                   f"facts.{name}: must have exactly non-empty string keys unit, description"))
            elif entry["unit"] not in FACT_UNITS:
                out.append(Problem(p, "manifest_facts",
                                   f"facts.{name}: unit must be one of {', '.join(sorted(FACT_UNITS))}"))
    if out:
        return out
    wl, nr, sa = set(policy["license_whitelist"]), set(policy["notice_required"]), set(policy["share_alike"])
    if not nr <= wl:
        out.append(Problem(p, "manifest_policy", "notice_required must be a subset of license_whitelist"))
    if not sa <= nr:
        out.append(Problem(p, "manifest_policy", "share_alike must be a subset of notice_required"))
    if set(ce) != set(policy["categories"]):
        out.append(Problem(p, "manifest_policy", "policy.category_eda keys must equal policy.categories"))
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
        unknown = sorted(set(b) - BOARD_ENTRY_KEYS)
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


def check_truth(truth: dict, board_id: str, policy: dict, vocab: dict) -> list[Problem]:
    s = board_id
    out = []
    for key in sorted(set(truth) - TRUTH_KEYS):
        out.append(Problem(s, "truth_unknown_key", key))
    if truth.get("schema_version") != 2:
        out.append(Problem(s, "truth_schema", "schema_version must be 2"))
    if truth.get("board") != board_id:
        out.append(Problem(s, "truth_board", "board must equal the board id"))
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
        for key in ("name", "expect"):
            if key not in f:
                out.append(Problem(s, "truth_missing_key", f"{label}: {key}"))
        name = f.get("name")
        unit = None
        if not isinstance(name, str) or not FACT_NAME_RE.fullmatch(name) or name in names:
            out.append(Problem(s, "truth_bad_name", f"{label}: name must match [a-z0-9_]+ and be unique"))
        else:
            names.add(name)
            if name not in vocab:
                out.append(Problem(s, "truth_unknown_fact", f"{label}: {name!r} is not defined in manifest [facts]"))
            else:
                unit = vocab[name]["unit"]
        for key in ("abs_tol", "rel_tol"):
            if key in f and (not _is_finite_number(f[key]) or f[key] < 0):
                out.append(Problem(s, "truth_bad_expect", f"{label}: {key} must be a finite non-negative number"))
        if "expect" in f:
            expect = f["expect"]
            if not _is_finite_number(expect):
                out.append(Problem(s, "truth_bad_expect", f"{label}: expect must be a finite number"))
            elif "abs_tol" not in f and "rel_tol" not in f and not _is_int(expect):
                out.append(Problem(s, "truth_bad_expect",
                                   f"{label}: exact expect must be an integer (add abs_tol/rel_tol for decimals)"))
            elif unit == "count" and not _is_int(expect):
                out.append(Problem(s, "truth_bad_expect", f"{label}: expect must be an integer for unit count"))
        source = f.get("source")
        if not isinstance(source, str) or not source.strip():
            out.append(Problem(s, "truth_missing_source", f"{label}: source is required"))
        elif "copperlens" in source.lower():
            out.append(Problem(s, "truth_source_cites_copperlens", f"{label}: facts must be derived independently"))
    return out


# ---------------------------------------------------------------- verify


def check_board(board_dir: Path, policy: dict, vocab: dict) -> tuple[list[Problem], dict | None]:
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
            out += check_truth(load_toml(truth_path), scope, policy, vocab)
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
    vocab = manifest["facts"]
    problems += scan_pii((corpus / "manifest.toml").read_bytes(), "manifest.toml", "manifest")
    descriptions = "\n".join(e["description"] for e in vocab.values()).encode()
    problems += scan_keywords(descriptions, "manifest.toml [facts]", policy["forbidden_keywords"], "manifest")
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
        bprobs, meta = check_board(boards_dir / bid, policy, vocab)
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

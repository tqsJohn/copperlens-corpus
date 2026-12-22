#!/usr/bin/env python3
"""Corpus runner for copperlens-corpus: verify / pack.

Single file, Python 3.11+ standard library only.

  verify  static compliance gate for boards and version pairs
          (layout, licenses, provenance, zip safety, PII)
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

RUNNER_VERSION = "2.1.0"

BOARD_ID_RE = re.compile(
    r"^(kicad|eagle|altium|easyeda|diptrace|allegro|orcad|siemens|protel|circuitmaker|designspark)"
    r"-[a-z0-9][a-z0-9-]{1,40}$"
)
ALLOWED_FILES = frozenset({"board.zip", "meta.toml", "truth.toml", "LICENSE", "NOTICE"})
PAIR_ALLOWED_FILES = frozenset({"old.zip", "new.zip", "meta.toml", "truth.toml", "LICENSE", "NOTICE"})
OPTIONAL_FILES = frozenset({"NOTICE"})
SIDES = ("old", "new")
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
BOARD_ENTRY_KEYS = ("id", "eda", "category", "path")
PAIR_ENTRY_KEYS = ("id", "eda", "path")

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
PAIR_META_STR_KEYS = (
    "id",
    "title",
    "eda",
    "source_repo",
    "license",
    "license_evidence",
    "attribution",
    "retrieved",
)
PAIR_META_REQUIRED = frozenset(PAIR_META_STR_KEYS) | {"schema_version", *SIDES}
PAIR_META_OPTIONAL = frozenset({"notes"})
SIDE_STR_KEYS = (
    "eda_version",
    "eda_version_source",
    "source_commit",
    "source_url",
    "license_url",
    "packaging",
    "upstream_sha256",
    "zip_sha256",
)
SIDE_REQUIRED = frozenset(SIDE_STR_KEYS) | {"files"}
SIDE_OPTIONAL = frozenset({"modifications"})
FILE_KEYS = frozenset({"member", "sha256", "upstream_path", "upstream_sha256"})
MOD_KEYS = frozenset({"member", "kind", "description", "upstream_sha256", "sha256"})
TRUTH_SCHEMA = {"board": 2, "pair": 1}
FACT_KEYS = frozenset({"name", "expect", "source", "abs_tol", "rel_tol"})
FACT_VOCAB_KEYS = frozenset({"unit", "description"})
FACT_UNITS = frozenset({"count", "nm", "um2"})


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


def _check_vocab(facts: object, table: str) -> list[Problem]:
    p = "manifest"
    if not isinstance(facts, dict):
        return [Problem(p, "manifest_type", f"[{table}] must be a table of fact tables")]
    out = []
    for name, entry in sorted(facts.items()):
        if not FACT_NAME_RE.fullmatch(name):
            out.append(Problem(p, "manifest_facts", f"{table}.{name}: name must match [a-z0-9_]+"))
        if (not isinstance(entry, dict) or set(entry) != FACT_VOCAB_KEYS
                or not all(isinstance(v, str) and v.strip() for v in entry.values())):
            out.append(Problem(p, "manifest_facts",
                               f"{table}.{name}: must have exactly non-empty string keys unit, description"))
        elif entry["unit"] not in FACT_UNITS:
            out.append(Problem(p, "manifest_facts",
                               f"{table}.{name}: unit must be one of {', '.join(sorted(FACT_UNITS))}"))
    return out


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
    if "facts" not in manifest:
        out.append(Problem(p, "manifest_missing_key", "[facts]"))
    for table in ("facts", "pair_facts"):
        if table in manifest:
            out += _check_vocab(manifest[table], table)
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


def _check_entries(manifest: dict, kind: str, keys: tuple[str, ...], seen: set[str]) -> list[Problem]:
    """Problems of the [[boards]] or [[pairs]] entries; adds their ids to seen."""
    policy = manifest["policy"]
    p = "manifest"
    entries = manifest.get(f"{kind}s", [])
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        return [Problem(p, "manifest_type", f"[[{kind}s]] must be an array of tables")]
    out = []
    for i, e in enumerate(entries):
        label = f"{kind}s[{i}]"
        missing = sorted(set(keys) - set(e))
        for key in missing:
            out.append(Problem(p, f"manifest_{kind}_missing_key", f"{label}: {key}"))
        for key in sorted(set(e) - set(keys)):
            out.append(Problem(p, f"manifest_{kind}_unknown_key", f"{label}: {key}"))
        if missing:
            continue
        if not all(isinstance(e[key], str) for key in keys):
            out.append(Problem(p, "manifest_type", f"{label}: {'/'.join(keys)} must be strings"))
            continue
        eid, eda, path = e["id"], e["eda"], e["path"]
        label = f"{label} ({eid})"
        if not BOARD_ID_RE.match(eid):
            out.append(Problem(p, f"manifest_{kind}_id", f"{label}: id does not match the board id pattern"))
        if eid in seen:
            out.append(Problem(p, f"manifest_{kind}_id", f"{label}: duplicate id"))
        seen.add(eid)
        if eid.split("-")[0] != eda:
            out.append(Problem(p, f"manifest_{kind}_id_prefix", f"{label}: id prefix must equal eda {eda!r}"))
        if path != f"{kind}s/{eid}":
            out.append(Problem(p, f"manifest_{kind}_path", f"{label}: path must be '{kind}s/{eid}'"))
        if "category" not in keys:
            continue
        cat = e["category"]
        if cat not in policy["categories"]:
            out.append(Problem(p, "manifest_board_category", f"{label}: unknown category {cat!r}"))
        elif eda not in policy["category_eda"][cat]:
            out.append(Problem(p, "manifest_board_eda", f"{label}: eda {eda!r} not allowed in category {cat!r}"))
    return out


def _check_all_entries(manifest: dict) -> list[Problem]:
    """Problems of [[boards]] and [[pairs]]; needs a policy without problems."""
    seen: set[str] = set()
    out = _check_entries(manifest, "board", BOARD_ENTRY_KEYS, seen)
    out += _check_entries(manifest, "pair", PAIR_ENTRY_KEYS, seen)
    return out


def check_manifest(manifest: dict) -> list[Problem]:
    return check_policy(manifest) or _check_all_entries(manifest)


def _entries_by_id(manifest: dict, key: str) -> dict[str, dict]:
    entries = manifest.get(key, [])
    if not isinstance(entries, list):
        return {}
    return {e["id"]: e for e in entries if isinstance(e, dict) and isinstance(e.get("id"), str)}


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


def _is_real_dir(path: Path) -> bool:
    return path.is_dir() and not path.is_symlink()


def _regular(entry_dir: Path, name: str) -> Path | None:
    p = entry_dir / name
    return p if p.is_file() and not p.is_symlink() else None


def check_entry_dir(entry_dir: Path, kind: str, allowed: frozenset[str]) -> list[Problem]:
    scope = entry_dir.name
    if not _is_real_dir(entry_dir):
        return [Problem(scope, f"{kind}_symlink" if entry_dir.is_symlink() else f"{kind}_missing", "not a directory")]
    out = []
    names = set()
    with os.scandir(entry_dir) as it:
        for entry in it:
            names.add(entry.name)
            if entry.is_symlink():
                out.append(Problem(scope, f"{kind}_symlink", entry.name))
            elif entry.is_dir() or entry.name not in allowed:
                out.append(Problem(scope, f"{kind}_unexpected_file", entry.name))
    for name in sorted(allowed - OPTIONAL_FILES - names):
        out.append(Problem(scope, f"{kind}_missing_file", name))
    lic = _regular(entry_dir, "LICENSE")
    if lic is not None and lic.stat().st_size == 0:
        out.append(Problem(scope, "license_empty", "LICENSE is empty"))
    return out


def list_entry_dirs(root: Path, kind: str, entries: dict[str, dict]) -> tuple[list[str], list[Problem]]:
    """Directory names below boards/ or pairs/ and the problems of their 1:1 match with the manifest."""
    dirs: list[str] = []
    out: list[Problem] = []
    if root.is_dir():
        for e in sorted(os.scandir(root), key=lambda e: e.name):
            if e.is_dir(follow_symlinks=False):
                dirs.append(e.name)
            else:
                out.append(Problem(f"{kind}s", f"{kind}_unexpected_file", e.name))
    for eid in dirs:
        if eid not in entries:
            out.append(Problem(eid, f"{kind}_not_in_manifest", f"directory has no [[{kind}s]] entry"))
    for eid in sorted(set(entries) - set(dirs)):
        out.append(Problem(eid, f"{kind}_missing", f"[[{kind}s]] entry without {kind}s/{eid}/"))
    return dirs, out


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


def _check_table(table: dict, str_keys: tuple[str, ...], required: frozenset[str], optional: frozenset[str],
                 scope: str) -> list[Problem]:
    """Unknown keys, missing keys and value types of a meta table."""
    out = []
    for key in sorted(set(table) - required - optional):
        out.append(Problem(scope, "meta_unknown_key", key))
    for key in sorted(required - set(table)):
        out.append(Problem(scope, "meta_missing_key", key))
    for key in str_keys:
        if key in table and not isinstance(table[key], str):
            out.append(Problem(scope, "meta_type", f"{key} must be a string"))
    for key in ("files", "modifications"):
        if key in table and not (isinstance(table[key], list) and all(isinstance(x, dict) for x in table[key])):
            out.append(Problem(scope, "meta_type", f"{key} must be an array of tables"))
    if "notes" in table and not isinstance(table["notes"], str):
        out.append(Problem(scope, "meta_type", "notes must be a string"))
    return out


def _check_common_meta(meta: dict, entry_id: str, policy: dict) -> list[Problem]:
    """Checks of the top-level keys that boards and pairs share."""
    s = entry_id
    out = []
    if meta["schema_version"] != 1:
        out.append(Problem(s, "meta_schema", "schema_version must be 1"))
    mid, eda = meta["id"], meta["eda"]
    if mid != entry_id or not BOARD_ID_RE.match(mid):
        out.append(Problem(s, "meta_id", f"id {mid!r} must equal the directory name and match the id pattern"))
    if mid.split("-")[0] != eda:
        out.append(Problem(s, "meta_id_prefix", f"id prefix must equal eda {eda!r}"))
    if meta["license"] not in policy["license_whitelist"]:
        out.append(Problem(s, "license_not_allowed", meta["license"]))
    if not meta["source_repo"].startswith("https://"):
        out.append(Problem(s, "meta_url", "source_repo must start with https://"))
    if not DATE_RE.match(meta["retrieved"]):
        out.append(Problem(s, "meta_date", "retrieved must be YYYY-MM-DD"))
    for key in ("attribution", "license_evidence", "title"):
        if not meta[key].strip():
            out.append(Problem(s, "meta_empty", f"{key} must not be empty"))
    return out


def _check_source(source: dict, repo: str, zip_key: str, scope: str) -> list[Problem]:
    """Checks of the keys that pin one zip to its upstream commit."""
    out = []
    commit = source["source_commit"]
    if not COMMIT_RE.match(commit):
        out.append(Problem(scope, "meta_commit", "source_commit must be 40 lowercase hex"))
    for key in ("source_url", "license_url"):
        url = source[key]
        if not (url.startswith(repo.rstrip("/") + "/") and commit in url):
            out.append(Problem(scope, "meta_url", f"{key} must start with source_repo and contain source_commit"))
    if source["packaging"] not in PACKAGING:
        out.append(Problem(scope, "meta_packaging", f"packaging must be one of {', '.join(PACKAGING)}"))
    for key in ("upstream_sha256", zip_key):
        if not SHA256_RE.match(source[key]):
            out.append(Problem(scope, "meta_sha", f"{key} must be 64 lowercase hex"))
    if not source["eda_version_source"].strip():
        out.append(Problem(scope, "meta_empty", "eda_version_source must not be empty"))
    return out


def check_meta(meta: dict, board_id: str, policy: dict, zip_sha256: str | None) -> list[Problem]:
    s = board_id
    out = _check_table(meta, META_STR_KEYS, META_REQUIRED, META_OPTIONAL, s)
    if out:
        return out
    out += _check_common_meta(meta, s, policy)
    out += _check_source(meta, meta["source_repo"], "board_zip_sha256", s)
    eda, cat = meta["eda"], meta["category"]
    if cat not in policy["categories"]:
        out.append(Problem(s, "meta_category", f"unknown category {cat!r}"))
    elif eda not in policy["category_eda"][cat]:
        out.append(Problem(s, "meta_eda", f"eda {eda!r} not allowed in category {cat!r}"))
    if zip_sha256 is not None and meta["board_zip_sha256"] != zip_sha256:
        out.append(Problem(s, "board_zip_sha_mismatch", "board_zip_sha256 != sha256(board.zip)"))
    return out


def check_pair_meta(meta: dict, pair_id: str, policy: dict) -> list[Problem]:
    s = pair_id
    out = _check_table(meta, PAIR_META_STR_KEYS, PAIR_META_REQUIRED, PAIR_META_OPTIONAL, s)
    for side in SIDES:
        if side not in meta:
            continue
        if isinstance(meta[side], dict):
            out += _check_table(meta[side], SIDE_STR_KEYS, SIDE_REQUIRED, SIDE_OPTIONAL, f"{s}/{side}")
        else:
            out.append(Problem(s, "meta_type", f"{side} must be a table"))
    if out:
        return out
    out += _check_common_meta(meta, s, policy)
    for side in SIDES:
        out += _check_source(meta[side], meta["source_repo"], "zip_sha256", f"{s}/{side}")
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


def check_provenance(meta: dict, scope: str, zip_key: str = "board_zip_sha256") -> list[Problem]:
    out = []
    files = [f for f in meta.get("files", []) if set(f) == FILE_KEYS]
    mods = meta.get("modifications", [])
    by_member = {f["member"]: f for f in files}
    if meta.get("packaging") == "upstream-zip":
        if mods:
            out.append(Problem(scope, "provenance_modified_upstream_zip", "upstream-zip boards must not have modifications"))
        if meta.get("upstream_sha256") != meta.get(zip_key):
            out.append(Problem(scope, "provenance_upstream_sha", f"upstream-zip: upstream_sha256 must equal {zip_key}"))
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


def check_truth(truth: dict, entry_id: str, policy: dict, vocab: dict, kind: str = "board") -> list[Problem]:
    s = entry_id
    out = []
    for key in sorted(set(truth) - {"schema_version", kind, "facts"}):
        out.append(Problem(s, "truth_unknown_key", key))
    if truth.get("schema_version") != TRUTH_SCHEMA[kind]:
        out.append(Problem(s, "truth_schema", f"schema_version must be {TRUTH_SCHEMA[kind]}"))
    if truth.get(kind) != entry_id:
        out.append(Problem(s, f"truth_{kind}", f"{kind} must equal the {kind} id"))
    facts = truth.get("facts", [])
    if not isinstance(facts, list) or not all(isinstance(f, dict) for f in facts):
        return out + [Problem(s, "truth_type", "facts must be an array of tables")]
    if len(facts) < policy["min_truth_facts"]:
        out.append(Problem(s, "truth_too_few_facts", f"{len(facts)} < {policy['min_truth_facts']}"))
    table = "facts" if kind == "board" else "pair_facts"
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
                out.append(Problem(s, "truth_unknown_fact", f"{label}: {name!r} is not defined in manifest [{table}]"))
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


def _scan_texts(entry_dir: Path, policy: dict) -> list[Problem]:
    """PII and keyword scan of the text files next to the zips."""
    scope = entry_dir.name
    out = []
    for name in ("meta.toml", "truth.toml", "LICENSE", "NOTICE"):
        p = _regular(entry_dir, name)
        if p is None:
            continue
        data = p.read_bytes()
        out += scan_pii(data, name, scope)
        if name.endswith(".toml"):
            out += scan_keywords(data, name, policy["forbidden_keywords"], scope)
    return out


def _load_entry_toml(entry_dir: Path, stem: str) -> tuple[dict | None, list[Problem]]:
    path = _regular(entry_dir, f"{stem}.toml")
    if path is None:
        return None, []
    try:
        return load_toml(path), []
    except tomllib.TOMLDecodeError as exc:
        return None, [Problem(entry_dir.name, f"{stem}_invalid", str(exc))]


def _read_notice(entry_dir: Path) -> bytes | None:
    notice = _regular(entry_dir, "NOTICE")
    return notice.read_bytes() if notice else None


def _has_bad_shape(problems: list[Problem]) -> bool:
    return any(p.code in ("meta_missing_key", "meta_type") for p in problems)


def check_board(board_dir: Path, policy: dict, vocab: dict) -> tuple[list[Problem], dict | None]:
    """All checks for one board directory. Returns problems and the parsed meta (or None)."""
    scope = board_dir.name
    out = check_entry_dir(board_dir, "board", ALLOWED_FILES)
    if not _is_real_dir(board_dir):
        return out, None
    zip_path = _regular(board_dir, "board.zip")
    zip_sha = None
    members: dict[str, str | None] = {}
    if zip_path is not None:
        zip_sha = sha256_file(zip_path)
        zprobs, members = check_zip(zip_path, policy, scope)
        out += zprobs
    out += _scan_texts(board_dir, policy)
    meta, probs = _load_entry_toml(board_dir, "meta")
    out += probs
    if meta is not None:
        mprobs = check_meta(meta, scope, policy, zip_sha)
        out += mprobs
        if _has_bad_shape(mprobs):
            meta = None
        else:
            out += check_notice(meta, _read_notice(board_dir), policy, scope)
            if zip_path is not None:
                out += check_files_table(meta, members, scope)
            out += check_provenance(meta, scope)
    truth, probs = _load_entry_toml(board_dir, "truth")
    out += probs
    if truth is not None:
        out += check_truth(truth, scope, policy, vocab)
    return out, meta


def check_pair(pair_dir: Path, policy: dict, vocab: dict) -> tuple[list[Problem], dict | None]:
    """All checks for one version pair directory. Returns problems and the parsed meta (or None)."""
    scope = pair_dir.name
    out = check_entry_dir(pair_dir, "pair", PAIR_ALLOWED_FILES)
    zips: dict[str, tuple[str, dict[str, str | None]]] = {}
    for side in SIDES:
        zip_path = _regular(pair_dir, f"{side}.zip")
        if zip_path is not None:
            zprobs, members = check_zip(zip_path, policy, f"{scope}/{side}")
            out += zprobs
            zips[side] = (sha256_file(zip_path), members)
    if len(zips) == 2 and zips["old"][0] == zips["new"][0]:
        out.append(Problem(scope, "pair_identical_zips", "old.zip and new.zip have the same sha256"))
    out += _scan_texts(pair_dir, policy)
    meta, probs = _load_entry_toml(pair_dir, "meta")
    out += probs
    if meta is not None:
        mprobs = check_pair_meta(meta, scope, policy)
        out += mprobs
        if _has_bad_shape(mprobs):
            meta = None
        else:
            notice = _read_notice(pair_dir)
            for side in SIDES:
                s = f"{scope}/{side}"
                out += check_notice({**meta[side], "license": meta["license"]}, notice, policy, s)
                if side in zips:
                    zip_sha, members = zips[side]
                    if meta[side]["zip_sha256"] != zip_sha:
                        out.append(Problem(s, "zip_sha_mismatch", f"zip_sha256 != sha256({side}.zip)"))
                    out += check_files_table(meta[side], members, s)
                out += check_provenance(meta[side], s, "zip_sha256")
    truth, probs = _load_entry_toml(pair_dir, "truth")
    out += probs
    if truth is not None:
        out += check_truth(truth, scope, policy, vocab, "pair")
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


def _verify_boards(corpus: Path, manifest: dict, board_ids: list[str] | None) -> tuple[int, list[Problem]]:
    """Check the manifest entries and the boards; needs a policy without problems."""
    problems = _check_all_entries(manifest)
    policy = manifest["policy"]
    vocab = manifest["facts"]
    problems += scan_pii((corpus / "manifest.toml").read_bytes(), "manifest.toml", "manifest")
    for table in ("facts", "pair_facts"):
        descriptions = "\n".join(e["description"] for e in manifest.get(table, {}).values()).encode()
        problems += scan_keywords(descriptions, f"manifest.toml [{table}]", policy["forbidden_keywords"], "manifest")
    boards_dir = corpus / "boards"
    entries = _entries_by_id(manifest, "boards")
    if board_ids is None:
        dirs, dprobs = list_entry_dirs(boards_dir, "board", entries)
        problems += dprobs
    else:
        dirs = []
        for bid in board_ids:
            if _is_real_dir(boards_dir / bid):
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


def _verify_pairs(corpus: Path, manifest: dict) -> tuple[int, list[Problem]]:
    """Check pairs/ against [[pairs]] and every pair in it; needs a policy without problems."""
    pairs_dir = corpus / "pairs"
    if os.path.lexists(pairs_dir) and not _is_real_dir(pairs_dir):
        return 0, [Problem("pairs", "pairs_not_a_directory", "pairs/ must be a directory, not a symlink or a file")]
    entries = _entries_by_id(manifest, "pairs")
    dirs, problems = list_entry_dirs(pairs_dir, "pair", entries)
    for pid in dirs:
        pprobs, meta = check_pair(pairs_dir / pid, manifest["policy"], manifest.get("pair_facts", {}))
        problems += pprobs
        if meta is not None and pid in entries and entries[pid].get("eda") != meta["eda"]:
            problems.append(Problem(pid, "manifest_eda_mismatch", "manifest eda != meta.eda"))
    return len(dirs), problems


def verify_corpus(corpus: Path, board_ids: list[str] | None) -> tuple[int, list[Problem]]:
    """Check the manifest and the boards (all, or only board_ids)."""
    manifest = load_manifest(corpus)
    problems = check_policy(manifest)
    return (0, problems) if problems else _verify_boards(corpus, manifest, board_ids)


def verify_pairs(corpus: Path) -> tuple[int, list[Problem]]:
    """Check the manifest policy and all version pairs."""
    manifest = load_manifest(corpus)
    problems = check_policy(manifest)
    return (0, problems) if problems else _verify_pairs(corpus, manifest)


def cmd_verify(args: argparse.Namespace) -> int:
    corpus = args.corpus.resolve()
    ids = [x for x in args.boards.split(",") if x] if args.boards else None
    try:
        manifest = load_manifest(corpus)
    except UsageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    n = pairs = 0
    problems = check_policy(manifest)
    if not problems:
        n, problems = _verify_boards(corpus, manifest, ids)
        if ids is None:
            pairs, pprobs = _verify_pairs(corpus, manifest)
            problems += pprobs
    problems = sorted(problems, key=lambda p: (p.scope, p.code, p.detail))
    if args.json:
        doc = {
            "ok": not problems,
            "boards": n,
            "pairs": pairs,
            "problems": [{"scope": p.scope, "code": p.code, "detail": p.detail} for p in problems],
        }
        print(json.dumps(doc))
    else:
        for p in problems:
            print(f"FAIL {p.scope} {p.code}: {p.detail}")
        if pairs:
            print(f"pairs: {pairs} checked")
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
    p.add_argument("--boards", help="comma-separated board ids (skips pairs, manifest 1:1 and coverage checks)")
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

#!/usr/bin/env python3
"""Standard-library validator for WayonPacks."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

PACK_KEYS = {"schema", "id", "name", "description", "version", "signature", "match", "patches"}
MATCH_KEYS = {"any", "all"}
CLAUSE_KEYS = {"prop", "equals", "prefix", "contains"}
PATCH_KEYS = {"id", "description", "file", "offset", "expect", "replace"}
RECIPE_KEYS = {"schema", "id", "profile_version", "match", "profile", "packs"}
REGISTRY_KEYS = {"schema", "packs"}
REGISTRY_ENTRY_KEYS = {"id", "version", "path", "sha256", "targets"}

ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
OFFSET_RE = re.compile(r"^0[xX][0-9A-Fa-f]+$")
HEX_DIGIT_RE = re.compile(r"^[0-9A-Fa-f]+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def parse_hex_bytes(value: str, label: str, errors: list[str]) -> bytes | None:
    if not isinstance(value, str):
        errors.append(f"{label}: must be a string")
        return None
    stripped = "".join(ch for ch in value if not ch.isspace())
    if stripped.lower().startswith("0x"):
        stripped = stripped[2:]
    if not stripped:
        errors.append(f"{label}: hex byte string must not be empty")
        return None
    if len(stripped) % 2 != 0:
        errors.append(f"{label}: hex byte string must have an even number of digits")
        return None
    if not HEX_DIGIT_RE.match(stripped):
        errors.append(f"{label}: invalid hex digits")
        return None
    return bytes.fromhex(stripped)


def valid_guest_path(path: str) -> bool:
    if not isinstance(path, str) or not path.startswith("/") or path.endswith("/"):
        return False
    if any(ord(ch) < 0x20 or ch == "\\" for ch in path):
        return False
    parts = path[1:].split("/")
    return all(part not in ("", ".", "..") for part in parts)


def check_offset(value: object, label: str, errors: list[str]) -> None:
    if isinstance(value, bool):
        errors.append(f"{label}: offset must be a non-negative integer or 0x hex string")
    elif isinstance(value, int):
        if value < 0 or value > 9_000_000_000_000_000:
            errors.append(f"{label}: offset integer out of range")
    elif isinstance(value, str):
        if not OFFSET_RE.match(value):
            errors.append(f"{label}: offset string must match ^0[xX][0-9A-Fa-f]+$")
    else:
        errors.append(f"{label}: offset must be a non-negative integer or 0x hex string")


def load_json(path: Path, errors: list[str]) -> object | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        errors.append(f"{path}: invalid JSON: {exc}")
        return None


def validate_pack(path: Path, errors: list[str]) -> dict | None:
    doc = load_json(path, errors)
    if doc is None:
        return None
    if not isinstance(doc, dict):
        errors.append(f"{path}: root must be an object")
        return None

    extra = set(doc.keys()) - PACK_KEYS
    if extra:
        errors.append(f"{path}: unknown keys {sorted(extra)}")

    if doc.get("schema") != 1 or isinstance(doc.get("schema"), bool):
        errors.append(f"{path}: schema must be integer 1")

    pid = doc.get("id")
    if not isinstance(pid, str) or not ID_RE.match(pid):
        errors.append(f"{path}: id must match {ID_RE.pattern}")
        return None

    if "name" in doc and not isinstance(doc["name"], str):
        errors.append(f"{path}: name must be a string")
    if "description" in doc and not isinstance(doc["description"], str):
        errors.append(f"{path}: description must be a string")
    if "signature" in doc and not isinstance(doc["signature"], str):
        errors.append(f"{path}: signature must be a string")

    version = doc.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        errors.append(f"{path}: version must be integer >= 1")

    match = doc.get("match")
    if not isinstance(match, dict):
        errors.append(f"{path}: missing or invalid match object")
    else:
        extra_m = set(match.keys()) - MATCH_KEYS
        if extra_m:
            errors.append(f"{path}: unknown match keys {sorted(extra_m)}")
        has_nonempty = False
        for key in ("any", "all"):
            if key not in match:
                continue
            clauses = match[key]
            if not isinstance(clauses, list):
                errors.append(f"{path}: match.{key} must be an array")
                continue
            if clauses:
                has_nonempty = True
            for i, clause in enumerate(clauses):
                cl = f"{path}: match.{key}[{i}]"
                if not isinstance(clause, dict):
                    errors.append(f"{cl}: must be an object")
                    continue
                extra_c = set(clause.keys()) - CLAUSE_KEYS
                if extra_c:
                    errors.append(f"{cl}: unknown keys {sorted(extra_c)}")
                if not isinstance(clause.get("prop"), str) or not clause["prop"]:
                    errors.append(f"{cl}: prop must be a non-empty string")
                ops = [op for op in ("equals", "prefix", "contains") if op in clause]
                if len(ops) != 1:
                    errors.append(f"{cl}: must specify exactly one of equals, prefix, contains")
                else:
                    val = clause[ops[0]]
                    if not isinstance(val, str) or not val:
                        errors.append(f"{cl}: {ops[0]} must be a non-empty string")
        if not has_nonempty:
            errors.append(f"{path}: match needs a non-empty 'any' or 'all' array")

    patches = doc.get("patches")
    if not isinstance(patches, list) or not patches:
        errors.append(f"{path}: patches must be a non-empty array")
        return doc

    seen_patch_ids: set[str] = set()
    for i, entry in enumerate(patches):
        pl = f"{path}: patches[{i}]"
        if not isinstance(entry, dict):
            errors.append(f"{pl}: must be an object")
            continue
        extra_p = set(entry.keys()) - PATCH_KEYS
        if extra_p:
            errors.append(f"{pl}: unknown keys {sorted(extra_p)}")
        eid = entry.get("id")
        if not isinstance(eid, str) or not eid:
            errors.append(f"{pl}: id must be a non-empty string")
        elif eid in seen_patch_ids:
            errors.append(f"{pl}: duplicate patch id '{eid}'")
        else:
            seen_patch_ids.add(eid)
        if not isinstance(entry.get("description"), str) or not entry["description"]:
            errors.append(f"{pl}: description must be a non-empty string")
        fpath = entry.get("file")
        if not valid_guest_path(fpath):
            errors.append(f"{pl}: file must be a guest-absolute path without . or .. components")
        if "offset" not in entry:
            errors.append(f"{pl}: missing offset")
        else:
            check_offset(entry["offset"], f"{pl}.offset", errors)
        expect_b = parse_hex_bytes(entry.get("expect"), f"{pl}.expect", errors)
        replace_b = parse_hex_bytes(entry.get("replace"), f"{pl}.replace", errors)
        if expect_b is not None and replace_b is not None and len(expect_b) != len(replace_b):
            errors.append(
                f"{pl}: expect length ({len(expect_b)}) != replace length ({len(replace_b)})"
            )

    return doc


def validate_repo(root: Path) -> tuple[list[str], dict[str, int]]:
    errors: list[str] = []

    packs_dir = root / "packs"
    recipes_dir = root / "recipes"
    registry_path = root / "registry.json"

    if not packs_dir.is_dir():
        return [f"Missing directory: {packs_dir}"], {}
    if not recipes_dir.is_dir():
        return [f"Missing directory: {recipes_dir}"], {}
    if not registry_path.is_file():
        return [f"Missing file: {registry_path}"], {}

    pack_files = sorted(packs_dir.glob("*.wpack.json"))
    packs_by_id: dict[str, tuple[Path, dict]] = {}
    total_patches = 0

    for pf in pack_files:
        doc = validate_pack(pf, errors)
        if doc is None:
            continue
        pid = doc["id"]
        if pid in packs_by_id:
            errors.append(f"{pf}: duplicate pack id '{pid}' (also in {packs_by_id[pid][0]})")
        else:
            packs_by_id[pid] = (pf, doc)
        if isinstance(doc.get("patches"), list):
            total_patches += len(doc["patches"])

    # Validate registry.json
    reg_doc = load_json(registry_path, errors)
    reg_ids: set[str] = set()
    if isinstance(reg_doc, dict):
        extra_r = set(reg_doc.keys()) - REGISTRY_KEYS
        if extra_r:
            errors.append(f"{registry_path}: unknown keys {sorted(extra_r)}")
        if reg_doc.get("schema") != 1 or isinstance(reg_doc.get("schema"), bool):
            errors.append(f"{registry_path}: schema must be integer 1")
        entries = reg_doc.get("packs")
        if not isinstance(entries, list):
            errors.append(f"{registry_path}: packs must be an array")
        else:
            for i, entry in enumerate(entries):
                rl = f"{registry_path}: packs[{i}]"
                if not isinstance(entry, dict):
                    errors.append(f"{rl}: must be an object")
                    continue
                extra_e = set(entry.keys()) - REGISTRY_ENTRY_KEYS
                if extra_e:
                    errors.append(f"{rl}: unknown keys {sorted(extra_e)}")
                rid = entry.get("id")
                if not isinstance(rid, str) or not ID_RE.match(rid):
                    errors.append(f"{rl}: invalid id")
                    continue
                if rid in reg_ids:
                    errors.append(f"{rl}: duplicate registry id '{rid}'")
                reg_ids.add(rid)

                if rid not in packs_by_id:
                    errors.append(f"{rl}: references missing pack id '{rid}'")
                    continue

                pf, pdoc = packs_by_id[rid]
                expected_rel = pf.relative_to(root).as_posix()
                if entry.get("path") != expected_rel:
                    errors.append(f"{rl}: path '{entry.get('path')}' != '{expected_rel}'")
                if entry.get("version") != pdoc.get("version"):
                    errors.append(
                        f"{rl}: version {entry.get('version')} != pack version {pdoc.get('version')}"
                    )
                sha = entry.get("sha256")
                actual_sha = hashlib.sha256(pf.read_bytes()).hexdigest()
                if not isinstance(sha, str) or not SHA256_RE.match(sha):
                    errors.append(f"{rl}: sha256 must be 64 lowercase hex characters")
                elif sha != actual_sha:
                    errors.append(f"{rl}: sha256 mismatch ({sha} != {actual_sha})")

                expected_targets = sorted({p["file"] for p in pdoc.get("patches", []) if isinstance(p, dict) and isinstance(p.get("file"), str)})
                if entry.get("targets") != expected_targets:
                    errors.append(f"{rl}: targets mismatch ({entry.get('targets')} != {expected_targets})")

            missing_from_reg = sorted(set(packs_by_id.keys()) - reg_ids)
            if missing_from_reg:
                errors.append(f"{registry_path}: missing packs {missing_from_reg}")
    elif reg_doc is not None:
        errors.append(f"{registry_path}: root must be an object")

    # Validate recipes
    recipe_files = sorted(recipes_dir.glob("*.json"))
    seen_recipe_ids: set[str] = set()
    for rf in recipe_files:
        rdoc = load_json(rf, errors)
        if not isinstance(rdoc, dict):
            if rdoc is not None:
                errors.append(f"{rf}: root must be an object")
            continue
        extra_rc = set(rdoc.keys()) - RECIPE_KEYS
        if extra_rc:
            errors.append(f"{rf}: unknown keys {sorted(extra_rc)}")
        if rdoc.get("schema") != 1 or isinstance(rdoc.get("schema"), bool):
            errors.append(f"{rf}: schema must be integer 1")
        rid = rdoc.get("id")
        if not isinstance(rid, str) or not ID_RE.match(rid):
            errors.append(f"{rf}: invalid id")
        elif rid in seen_recipe_ids:
            errors.append(f"{rf}: duplicate recipe id '{rid}'")
        else:
            seen_recipe_ids.add(rid)
        if not isinstance(rdoc.get("match"), list) or not all(isinstance(x, str) and x for x in rdoc["match"]):
            errors.append(f"{rf}: match must be an array of non-empty strings")
        if not isinstance(rdoc.get("profile"), dict):
            errors.append(f"{rf}: profile must be an object")
        rpacks = rdoc.get("packs")
        if not isinstance(rpacks, list) or not all(isinstance(x, str) for x in rpacks):
            errors.append(f"{rf}: packs must be an array of strings")
        else:
            if len(rpacks) != len(set(rpacks)):
                errors.append(f"{rf}: packs contains duplicate ids")
            for pid in rpacks:
                if pid not in packs_by_id:
                    errors.append(f"{rf}: references missing pack id '{pid}'")

    counts = {
        "packs": len(pack_files),
        "patches": total_patches,
        "recipes": len(recipe_files),
        "registry": len(reg_ids),
    }
    return errors, counts


def main() -> int:
    root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
    errors, counts = validate_repo(root)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"Validation FAILED with {len(errors)} error(s).", file=sys.stderr)
        return 1
    print(
        f"Validation OK: {counts['packs']} packs, {counts['patches']} patches, "
        f"{counts['recipes']} recipes, {counts['registry']} registry entries."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

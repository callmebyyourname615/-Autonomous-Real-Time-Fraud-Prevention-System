"""Verify and snapshot committed synthetic migration text before any database startup."""
import hashlib
import json
import re


def unique_fields(entries):
    result = dict(entries)
    if len(result) != len(entries):
        raise ValueError("Duplicate migration manifest field")
    return result


def verified_sources(directory):
    path = directory / "manifest.json"
    if path.is_symlink() or not path.is_file():
        raise ValueError("Invalid migration manifest path")
    manifest = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
    if (not isinstance(manifest, dict) or set(manifest) != {"schema_version", "migrations"}
            or type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1
            or not isinstance(manifest["migrations"], list) or not manifest["migrations"]):
        raise ValueError("Invalid migration manifest schema")
    entries = manifest["migrations"]
    for entry in entries:
        if (not isinstance(entry, dict) or set(entry) != {"file", "sha256"}
                or not isinstance(entry["file"], str) or not re.fullmatch(r"[0-9]{3}_[a-z0-9_]+[.]sql", entry["file"])
                or not isinstance(entry["sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])):
            raise ValueError("Invalid migration manifest entry")
    names = [entry["file"] for entry in entries]
    if (names != sorted(set(names)) or set(names) != {path.name for path in directory.glob("*.sql")}
            or [name[:3] for name in names] != [f"{number:03}" for number in range(1, len(names) + 1)]):
        raise ValueError("Migration manifest inventory/order mismatch")
    sources = {}
    for entry in entries:
        path = directory / entry["file"]
        if path.is_symlink() or not path.is_file():
            raise ValueError("Invalid migration source path")
        source = path.read_text(encoding="utf-8")
        if hashlib.sha256(source.encode("utf-8")).hexdigest() != entry["sha256"]:
            raise ValueError("Migration source checksum mismatch: " + entry["file"])
        sources[entry["file"]] = source
    return sources

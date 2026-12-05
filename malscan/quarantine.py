"""Quarantine: move detected files into a locked vault and allow restoring them.

Quarantined files are XOR-obfuscated so they can't be accidentally executed or
re-detected by other tools, and their original path is kept in a JSON index.
"""

import json
import os
import shutil
import time
import uuid
from typing import Dict, List

VAULT = os.path.join(os.path.expanduser("~"), ".malscan", "quarantine")
INDEX = os.path.join(VAULT, "index.json")
XOR_KEY = 0xA5


def _load() -> Dict[str, Dict]:
    if os.path.isfile(INDEX):
        with open(INDEX, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return {}


def _save(index: Dict[str, Dict]) -> None:
    os.makedirs(VAULT, exist_ok=True)
    tmp = INDEX + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(index, fh, indent=2)
    os.replace(tmp, INDEX)


def _xor_copy(src: str, dst: str) -> None:
    table = bytes(b ^ XOR_KEY for b in range(256))
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        for chunk in iter(lambda: fin.read(1024 * 1024), b""):
            fout.write(chunk.translate(table))


def quarantine(path: str, reason: str = "", sha256: str = "") -> str:
    path = os.path.abspath(path)
    os.makedirs(VAULT, mode=0o700, exist_ok=True)
    qid = uuid.uuid4().hex[:12]
    dst = os.path.join(VAULT, qid + ".bin")
    mode = os.stat(path).st_mode & 0o7777
    _xor_copy(path, dst)
    os.chmod(dst, 0o400)
    try:
        os.remove(path)
    except OSError:
        # Couldn't remove the original (e.g. no permission): undo, so the
        # vault never holds a copy that isn't listed anywhere.
        os.chmod(dst, 0o600)
        os.remove(dst)
        raise
    index = _load()
    index[qid] = {"original_path": path, "reason": reason, "sha256": sha256, "mode": mode,
                  "quarantined_at": time.strftime("%Y-%m-%dT%H:%M:%S")}
    _save(index)
    return qid


def list_items() -> List[Dict]:
    return [dict(id=k, **v) for k, v in sorted(_load().items(), key=lambda kv: kv[1]["quarantined_at"])]


def restore(qid: str, dest: str = "") -> str:
    index = _load()
    if qid not in index:
        raise KeyError("no quarantined item with id " + qid)
    item = index[qid]
    target = os.path.abspath(dest) if dest else item["original_path"]
    if os.path.exists(target):
        raise FileExistsError(target + " already exists; pass a different destination")
    os.makedirs(os.path.dirname(target), exist_ok=True)
    src = os.path.join(VAULT, qid + ".bin")
    _xor_copy(src, target)
    os.chmod(target, item.get("mode", 0o644) & ~0o111)  # restored without execute bit
    os.chmod(src, 0o600)
    os.remove(src)
    del index[qid]
    _save(index)
    return target


def delete(qid: str) -> None:
    index = _load()
    if qid not in index:
        raise KeyError("no quarantined item with id " + qid)
    src = os.path.join(VAULT, qid + ".bin")
    if os.path.exists(src):
        os.chmod(src, 0o600)
        os.remove(src)
    del index[qid]
    _save(index)


def purge_vault() -> None:
    if os.path.isdir(VAULT):
        shutil.rmtree(VAULT)

"""Core scanning engine."""

import hashlib
import os
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Iterator, List, Optional

from . import filetypes, quickscan
from .rules import MALICIOUS_THRESHOLD, PREFILTERS, RULES, SUSPICIOUS_THRESHOLD
from .signatures import SignatureDB

DEFAULT_MAX_SIZE = 100 * 1024 * 1024        # skip files larger than this
CONTENT_SCAN_LIMIT = 20 * 1024 * 1024       # only regex-scan the first N bytes
ARCHIVE_MAX_MEMBERS = 500                   # only look at the first N files in a zip
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".Trash"}
SELF_DIR = os.path.dirname(os.path.abspath(__file__))


def _inside(path: str, directory: str) -> bool:
    """True if path is directory itself or somewhere below it."""
    path, directory = os.path.abspath(path), os.path.abspath(directory)
    return path == directory or path.startswith(directory.rstrip(os.sep) + os.sep)


class Finding(dict):
    """A single detection: {'id', 'description', 'score'}."""


class FileResult(dict):
    """Scan result for one file (a dict so it serialises straight to JSON)."""

    @property
    def verdict(self) -> str:
        return self["verdict"]


def _verdict(score: int) -> str:
    if score >= MALICIOUS_THRESHOLD:
        return "malicious"
    if score >= SUSPICIOUS_THRESHOLD:
        return "suspicious"
    return "clean"


class Scanner:
    def __init__(self, signatures: Optional[SignatureDB] = None, max_size: int = DEFAULT_MAX_SIZE,
                 include_self: bool = False, follow_symlinks: bool = False):
        self.sigs = signatures or SignatureDB()
        self.max_size = max_size
        self.include_self = include_self
        self.follow_symlinks = follow_symlinks

    # -- discovery -----------------------------------------------------------
    def iter_files(self, target: str) -> Iterator[str]:
        target = os.path.abspath(os.path.expanduser(target))
        if os.path.isfile(target):
            yield target
            return
        for root, dirs, files in os.walk(target, followlinks=self.follow_symlinks):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            if not self.include_self and _inside(root, SELF_DIR):
                dirs[:] = []
                continue
            for name in files:
                path = os.path.join(root, name)
                if not self.follow_symlinks and os.path.islink(path):
                    continue
                yield path

    # -- single file ---------------------------------------------------------
    def scan_file(self, path: str) -> FileResult:
        result = FileResult(path=path, verdict="clean", score=0, findings=[], kind=None,
                            size=None, sha256=None, md5=None, error=None)
        try:
            st = os.stat(path)
            result["size"] = st.st_size
            if st.st_size > self.max_size:
                result["verdict"] = "skipped"
                result["error"] = "larger than max size"
                return result

            sha, md5 = hashlib.sha256(), hashlib.md5()
            content = bytearray()
            with open(path, "rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    sha.update(chunk)
                    md5.update(chunk)
                    if len(content) < CONTENT_SCAN_LIMIT:
                        content.extend(chunk[:CONTENT_SCAN_LIMIT - len(content)])
            data = bytes(content)
        except (OSError, PermissionError) as exc:
            result["verdict"] = "error"
            result["error"] = str(exc)
            return result

        result["sha256"], result["md5"] = sha.hexdigest(), md5.hexdigest()
        kind = filetypes.detect(data[:4096], path)
        result["kind"] = kind
        findings = self._analyze(path, data, kind, result["sha256"], result["md5"])
        score = sum(f["score"] for f in findings)

        if kind == "zip":
            archive_findings = self._scan_archive(path)
            findings.extend(archive_findings)
            # One bad file inside the archive decides it; don't let many
            # weak hits in different files add up to a false "malicious".
            per_member: Dict[str, int] = {}
            for f in archive_findings:
                per_member[f["member"]] = per_member.get(f["member"], 0) + f["score"]
            score += max(per_member.values(), default=0)

        result["findings"] = findings
        result["score"] = min(100, score)
        result["verdict"] = _verdict(result["score"])
        return result

    def _analyze(self, path: str, data: bytes, kind: str, sha256: str, md5: str) -> List[Dict]:
        """Run hash, rule and structural checks on one file's content."""
        findings: List[Dict] = []
        known = self.sigs.lookup(sha256, md5)
        if known:
            findings.append(Finding(id="hash_match", description="Known malware: " + known, score=100))

        lowered = data.lower()
        for rule in RULES:
            if rule.kinds and kind not in rule.kinds:
                continue
            literals = PREFILTERS.get(rule.id)
            if literals and not any(lit in lowered for lit in literals):
                continue
            if rule.pattern.search(data):
                findings.append(Finding(id=rule.id, description=rule.description, score=rule.score))

        for rid, desc, score in filetypes.structural_findings(path, kind, data):
            findings.append(Finding(id=rid, description=desc, score=score))

        if path.endswith(".plist"):
            launch = quickscan.launch_findings(path, data)
            if launch:
                # The plist-aware checks replace the plain-text LaunchAgent rule (no double counting).
                findings = [f for f in findings if f["id"] != "macos_launchagent_hidden"]
                findings += [Finding(id=rid, description=desc, score=score) for rid, desc, score in launch]
        return findings

    def _scan_archive(self, path: str) -> List[Dict]:
        """Scan the files inside a zip archive (one level deep, no nested archives).

        Office documents (.docx, .xlsx, ...) are zips too, but their parts are
        XML, not files a user would run, so they are left to the macro checks.
        """
        findings: List[Dict] = []
        try:
            with zipfile.ZipFile(path) as zf:
                names = zf.namelist()
                if "[Content_Types].xml" in names:
                    return findings
                for info in zf.infolist()[:ARCHIVE_MAX_MEMBERS]:
                    if info.is_dir() or info.flag_bits & 0x1:  # skip folders and encrypted entries
                        continue
                    try:
                        with zf.open(info) as fh:
                            # Read at most the scan limit, so zip bombs can't fill memory.
                            data = fh.read(CONTENT_SCAN_LIMIT)
                    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, EOFError):
                        continue
                    kind = filetypes.detect(data[:4096], info.filename)
                    sha = hashlib.sha256(data).hexdigest() if info.file_size <= CONTENT_SCAN_LIMIT else ""
                    md5 = hashlib.md5(data).hexdigest() if sha else ""
                    for f in self._analyze(info.filename, data, kind, sha, md5):
                        f["member"] = info.filename
                        f["description"] = "{} (inside archive: {})".format(f["description"], info.filename)
                        findings.append(f)
        except (zipfile.BadZipFile, OSError, RuntimeError, NotImplementedError):
            pass
        return findings

    # -- many files ----------------------------------------------------------
    def scan(self, targets: List[str], workers: int = 8, progress=None) -> Dict:
        start = time.time()
        paths = [p for t in targets for p in self.iter_files(t)]
        results: List[FileResult] = []
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            for i, res in enumerate(pool.map(self.scan_file, paths), 1):
                results.append(res)
                if progress:
                    progress(i, len(paths), res)
        counts: Dict[str, int] = {}
        for r in results:
            counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
        return {
            "targets": [os.path.abspath(os.path.expanduser(t)) for t in targets],
            "started": time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(start)),
            "duration_seconds": round(time.time() - start, 2),
            "files_scanned": len(results),
            "signatures_loaded": len(self.sigs),
            "rules_loaded": len(RULES),
            "counts": counts,
            "results": results,
        }

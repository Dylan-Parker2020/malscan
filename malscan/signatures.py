"""Hash-based signature database.

Built-in signatures cover the EICAR anti-malware test file. Extra hashes can be
loaded from text files with one entry per line:

    <sha256-or-md5>  <threat name>

Lines starting with '#' are ignored.
"""

import os
from typing import Dict, Iterable, Optional

BUILTIN_HASHES = {
    # EICAR standard anti-malware test file (68-byte canonical form)
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File",
    "44d88612fea8a8f36de82e1278abb02f": "EICAR-Test-File",
}

DEFAULT_DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "hashes.txt")
USER_DB = os.path.join(os.path.expanduser("~"), ".malscan", "hashes.txt")


class SignatureDB:
    def __init__(self, extra_files: Iterable[str] = ()):
        self.hashes: Dict[str, str] = dict(BUILTIN_HASHES)
        for path in [DEFAULT_DB, USER_DB, *extra_files]:
            if os.path.isfile(path):
                self.load(path)

    def load(self, path: str) -> int:
        count = 0
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                digest = parts[0].lower()
                if len(digest) not in (32, 64) or not all(c in "0123456789abcdef" for c in digest):
                    continue
                self.hashes[digest] = parts[1].strip() if len(parts) > 1 else "Known-Malware"
                count += 1
        return count

    def lookup(self, sha256: str, md5: str) -> Optional[str]:
        return self.hashes.get(sha256) or self.hashes.get(md5)

    def __len__(self) -> int:
        return len(self.hashes)


def add_user_hash(digest: str, name: str) -> str:
    digest = digest.strip().lower()
    if len(digest) not in (32, 64) or not all(c in "0123456789abcdef" for c in digest):
        raise ValueError("hash must be an MD5 (32 hex chars) or SHA-256 (64 hex chars)")
    os.makedirs(os.path.dirname(USER_DB), exist_ok=True)
    with open(USER_DB, "a", encoding="utf-8") as fh:
        fh.write("{}  {}\n".format(digest, name.strip() or "Known-Malware"))
    return USER_DB

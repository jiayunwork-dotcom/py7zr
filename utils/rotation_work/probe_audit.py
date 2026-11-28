import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os
sys.path.insert(0, "/workspace")
sys.path.insert(0, "/workspace/tests")
import builtins
real_open = builtins.open
def audit_open(file, mode="r", *a, **k):
    if any(ch in mode for ch in ("w","a","+")):
        print("WRITABLE OPEN:", repr(file), mode)
    return real_open(file, mode, *a, **k)
builtins.open = audit_open
import py7zr
from py7zr.rotation import rotate_password
CANARY = b"PLAINTEXT-CANARY-do-not-write-me-to-disk-0123456789" * 64
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td)
    src = tdp/"src"; src.mkdir()
    (src/"a.txt").write_bytes(CANARY+b"|a")
    (src/"empty").write_bytes(b"")
    target = tdp/"src.7z"
    with py7zr.SevenZipFile(target, "w", password="secret", header_encryption=True) as ar:
        ar.writeall(src, "src")
    print("--- rotation ---")
    rotate_password(target, tdp/"rot.7z", "secret", "new")

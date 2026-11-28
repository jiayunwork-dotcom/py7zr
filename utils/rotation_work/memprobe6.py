import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc
sys.path.insert(0, "/workspace")
import py7zr
from py7zr import rotation as rotmod

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td)
    workdir = tdp/"bigsrc"; workdir.mkdir()
    with (workdir/"m0.bin").open("wb") as f:
        f.write(os.urandom(size))
    src = tdp/"big.7z"
    with py7zr.SevenZipFile(src, "w", password="secret") as ar:
        ar.writeall(workdir, "bigsrc")
    dst = tdp/"rot.7z"
    tracemalloc.start(3)
    # instrument: snapshot at key points via monkeypatch
    orig_verify = rotmod._verify_folder
    def vwrap(*a, **k):
        r = orig_verify(*a, **k)
        gc.collect()
        cur, peak = tracemalloc.get_traced_memory()
        print("after verify: peak MiB", peak/1048576)
        return r
    rotmod._verify_folder = vwrap
    orig_re = rotmod._reencrypt_folder
    def rwrap(*a, **k):
        r = orig_re(*a, **k)
        gc.collect()
        cur, peak = tracemalloc.get_traced_memory()
        print("after reencrypt: peak MiB", peak/1048576)
        return r
    rotmod._reencrypt_folder = rwrap
    rotmod.rotate_password(src, dst, "secret", "new")
    cur, peak = tracemalloc.get_traced_memory()
    print("FINAL peak MiB", peak/1048576)
    snap = tracemalloc.take_snapshot()
    for s in snap.statistics("lineno")[:10]:
        print(s)
    tracemalloc.stop()

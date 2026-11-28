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
    tracemalloc.start(10)
    orig = rotmod._reencrypt_header
    def hwrap(*a, **k):
        r = orig(*a, **k)
        snap = tracemalloc.take_snapshot()
        big = [s for s in snap.statistics("traceback") if s.size > 1_000_000]
        print("big allocations after header rewrite:", len(big))
        for s in big[:5]:
            print(s)
            for line in s.traceback.format()[:8]:
                print("   ", line)
        return r
    rotmod._reencrypt_header = hwrap
    rotmod.rotate_password(src, dst, "secret", "new")
    tracemalloc.stop()

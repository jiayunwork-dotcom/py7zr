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
    orig = rotmod._reencrypt_header
    def hwrap(*a, **k):
        gc.collect(); print("before header rewrite MiB", tracemalloc.get_traced_memory()[1]/1048576)
        r = orig(*a, **k)
        gc.collect(); print("after header rewrite MiB", tracemalloc.get_traced_memory()[1]/1048576)
        for s in tracemalloc.take_snapshot().statistics("lineno")[:6]:
            print("   ", s)
        return r
    rotmod._reencrypt_header = hwrap
    rotmod.rotate_password(src, dst, "secret", "new")
    tracemalloc.stop()

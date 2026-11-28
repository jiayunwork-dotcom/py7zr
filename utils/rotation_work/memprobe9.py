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
    def hwrap(header, dst_fp, afterheader, new_password):
        gc.collect()
        s0 = tracemalloc.take_snapshot()
        r = orig(header, dst_fp, afterheader, new_password)
        gc.collect()
        s1 = tracemalloc.take_snapshot()
        for stat in s1.compare_to(s0, "lineno")[:12]:
            print(stat)
        return r
    rotmod._reencrypt_header = hwrap
    rotmod.rotate_password(src, dst, "secret", "new")
    tracemalloc.stop()

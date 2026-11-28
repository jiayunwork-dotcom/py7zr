import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.rotation import rotate_password

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m0.bin").open("wb") as fp: fp.write(os.urandom(size))
    with (wd/"m1.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")
    dst = tdp/"rot.7z"
    # mimic test exactly: start right before the call
    tracemalloc.start()
    rotate_password(src, dst, "secret", "new")
    cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print("default frames peak MiB", peak/1048576)

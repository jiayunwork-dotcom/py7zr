import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc
sys.path.insert(0, "/workspace")
import py7zr
from py7zr import rotation as rotmod

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    for i in range(2):
        with (wd/f"m{i}.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")
    dst = tdp/"rot.7z"
    tracemalloc.start(1)
    base_cur, base_peak = tracemalloc.get_traced_memory()
    print("baseline current MiB", base_cur/1048576)
    # phase: open
    from py7zr.py7zr import SevenZipFile
    arc = SevenZipFile(src.open("rb"), password="secret")
    print("after open cur/peak MiB", [x/1048576 for x in tracemalloc.get_traced_memory()])
    # biggest live allocations
    for s in tracemalloc.take_snapshot().statistics("lineno")[:8]:
        print("  ", s)
    tracemalloc.stop()
    arc.close()

import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.rotation import rotate_password

with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td)
    workdir = tdp/"bigsrc"; workdir.mkdir()
    size = 64*1024*1024
    with (workdir/"m0.bin").open("wb") as f:
        f.write(os.urandom(size))
    src = tdp/"big.7z"
    with py7zr.SevenZipFile(src, "w", password="secret") as ar:
        ar.writeall(workdir, "bigsrc")
    print("archive size", src.stat().st_size)
    dst = tdp/"rot.7z"
    tracemalloc.start(25)
    rotate_password(src, dst, "secret", "new")
    snap = tracemalloc.take_snapshot()
    cur, peak = tracemalloc.get_traced_memory()
    print("peak MiB", peak/1048576)
    for stat in snap.statistics("lineno")[:12]:
        print(stat)

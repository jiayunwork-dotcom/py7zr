import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.rotation import rotate_password

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    for i in range(2):
        with (wd/f"m{i}.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")
    dst = tdp/"rot.7z"
    tracemalloc.start()
    base,_ = tracemalloc.get_traced_memory()
    rotate_password(src, dst, "secret", "new")
    cur,peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print(f"baseline={base/1048576:.3f} MiB peak={peak/1048576:.3f} MiB increment={(peak-base)/1048576:.3f} MiB (limit 24)")

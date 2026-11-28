import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc
sys.path.insert(0, "/workspace")
import py7zr

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")
    tracemalloc.start(1)
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    cur, peak = tracemalloc.get_traced_memory()
    print("open cur/peak MiB", cur/1048576, peak/1048576)
    arc.extractall(factory=py7zr.io.NullIOFactory())
    print("after extract peak MiB", tracemalloc.get_traced_memory()[1]/1048576)
    tracemalloc.stop(); arc.close()

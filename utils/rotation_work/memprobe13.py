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
    tracemalloc.start(5)
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    gc.collect()
    cur, peak = tracemalloc.get_traced_memory()
    print("open peak MiB", peak/1048576)
    for s in tracemalloc.take_snapshot().statistics("traceback")[:8]:
        if s.size > 100000:
            print(s)
            for line in s.traceback.format()[:6]: print("  ", line)
    tracemalloc.stop()
    arc.close()

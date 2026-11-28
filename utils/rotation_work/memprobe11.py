import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc, io, lzma
sys.path.insert(0, "/workspace")
import py7zr

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="x", header_encryption=True) as ar: ar.writeall(wd,"s")
    raw = src.read_bytes()
    arc = py7zr.SevenZipFile(io.BytesIO(raw), password="x")
    h = arc.header; after = arc.afterheader
    h.password = "new"
    out = io.BytesIO(); out.write(raw[:after])
    tracemalloc.start(3)
    hp, hl, hc = h.write(out, after, encoded=True, encrypted=True)
    gc.collect()
    cur, peak = tracemalloc.get_traced_memory()
    print("encrypted-header rewrite peak MiB:", peak/1048576)
    snap = tracemalloc.take_snapshot()
    for s in snap.statistics("lineno")[:5]:
        print("  ", s)
    tracemalloc.stop()
    arc.close()

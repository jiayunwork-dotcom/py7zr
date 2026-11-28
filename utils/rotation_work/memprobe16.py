import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc, io
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.archiveinfo import Folder
from py7zr.properties import DEFAULT_FILTERS

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")
    tracemalloc.start(3)
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    h = arc.header; after = arc.afterheader
    print("baseline MiB", tracemalloc.get_traced_memory()[1]/1048576)
    buf = io.BytesIO()
    h.write(buf, 0, False)
    print("after raw header serialize MiB", tracemalloc.get_traced_memory()[1]/1048576, "size", buf.tell())
    folder = Folder(); folder.password="new"
    folder.prepare_coderinfo(filters=DEFAULT_FILTERS.ENCODED_HEADER_FILTER)
    gc.collect(); print("after prepare_coderinfo MiB", tracemalloc.get_traced_memory()[1]/1048576)
    comp = folder.get_compressor()
    buf.seek(0)
    out = open(tdp/"o","wb")
    comp.compress(buf, out); comp.flush(out)
    gc.collect(); print("after compress MiB", tracemalloc.get_traced_memory()[1]/1048576)
    tracemalloc.stop()
    arc.close()

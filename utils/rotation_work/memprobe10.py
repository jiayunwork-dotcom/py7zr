import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc, io, lzma
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.archiveinfo import Header
from py7zr.properties import DEFAULT_FILTERS

# What dict size does the default header filter imply?
f = DEFAULT_FILTERS.ENCODED_HEADER_FILTER
print("encoded header filter:", f)
props = lzma._encode_filter_properties(f[0])
print("encoded props:", props.hex())
dec = lzma._decode_filter_properties(lzma.FILTER_LZMA2, props)
print("decoded:", dec, "dict MiB:", dec.get("dict_size",0)/1048576)

# Header content size for a big archive: build one and measure
size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="x") as ar: ar.writeall(wd,"s")
    arc = py7zr.SevenZipFile(src.open("rb"), password="x")
    h = arc.header
    buf = io.BytesIO()
    tracemalloc.start(3)
    h.write(buf, arc.afterheader, encoded=True, encrypted=False)
    gc.collect()
    print("header-only rewrite peak MiB:", tracemalloc.get_traced_memory()[1]/1048576, "header bytes", buf.tell())
    tracemalloc.stop()
    arc.close()

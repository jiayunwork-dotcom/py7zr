import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc, lzma
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.compressor import SevenZipCompressor
from py7zr.properties import DEFAULT_FILTERS

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")
    tracemalloc.start(3)
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    print("baseline MiB", tracemalloc.get_traced_memory()[1]/1048576)
    # Just the LZMA1Compressor construction (native coder)
    f = DEFAULT_FILTERS.ENCODED_HEADER_FILTER[0]
    c1 = lzma.LZMACompressor(format=lzma.FORMAT_RAW, filters=[lzma._encode_filter_properties and f])
    gc.collect(); print("after naive LZMACompressor MiB", tracemalloc.get_traced_memory()[1]/1048576)
    del c1; gc.collect(); print("after del MiB", tracemalloc.get_traced_memory()[1]/1048576)
    c2 = SevenZipCompressor(filters=DEFAULT_FILTERS.ENCODED_HEADER_FILTER, password=None)
    gc.collect(); print("after SevenZipCompressor MiB", tracemalloc.get_traced_memory()[1]/1048576)
    tracemalloc.stop()
    arc.close()

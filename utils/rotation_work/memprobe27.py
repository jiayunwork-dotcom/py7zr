import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.compressor import SevenZipDecompressor
from py7zr.io import NullIO
from py7zr.properties import get_default_blocksize

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m0.bin").open("wb") as fp: fp.write(os.urandom(size))
    with (wd/"m1.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    folder = arc.header.main_streams.unpackinfo.folders[0]
    ps = arc.header.main_streams.packinfo.packsizes[0]
    tracemalloc.start(1)
    print("before dec MiB", tracemalloc.get_traced_memory()[1]/1048576)
    dec = SevenZipDecompressor(folder.coders, ps, folder.unpacksizes, folder.crc, "secret")
    gc.collect(); print("after dec construct MiB", tracemalloc.get_traced_memory()[1]/1048576)
    arc.fp.seek(arc.afterheader); sink=NullIO(); rem=folder.get_unpack_size(); bs=get_default_blocksize()
    while rem:
        c = dec.decompress(arc.fp, min(rem,bs))
        if not c: break
        sink.write(c); rem-=len(c)
    gc.collect(); cur,peak = tracemalloc.get_traced_memory()
    print("after full decode peak MiB", peak/1048576)
    for s in tracemalloc.take_snapshot().statistics("lineno")[:6]: print("  ",s)
    tracemalloc.stop(); arc.close()

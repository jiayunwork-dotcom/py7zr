import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc, resource
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.compressor import SevenZipDecompressor
from py7zr.io import NullIO
from py7zr.properties import get_default_blocksize

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")

    # Replicate rotate: open (tracemalloc running) then verify then reenc then header
    tracemalloc.start(3)
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    h = arc.header; streams = h.main_streams; folder = streams.unpackinfo.folders[0]
    packsize = streams.packinfo.packsizes[0]
    print("after open traced MiB", tracemalloc.get_traced_memory()[1]/1048576)
    # verify
    arc.fp.seek(arc.afterheader)
    dec = SevenZipDecompressor(folder.coders, packsize, folder.unpacksizes, folder.crc, "secret")
    sink = NullIO(); rem = folder.get_unpack_size(); bs = get_default_blocksize()
    while rem > 0:
        c = dec.decompress(arc.fp, min(rem, bs))
        if not c: break
        sink.write(c); rem -= len(c)
    del dec; gc.collect()
    print("after verify traced MiB", tracemalloc.get_traced_memory()[1]/1048576)
    # reenc
    from py7zr.compressor import AESDecompressor, AESCompressor
    out = open(tdp/"o.bin","wb")
    d2 = AESDecompressor(folder.coders[0]["properties"], "secret"); e2 = AESCompressor("new")
    arc.fp.seek(arc.afterheader); r2 = packsize
    while r2:
        d = arc.fp.read(min(1<<20,r2)); r2 -= len(d)
        p = d2.decompress(d)
        if p: out.write(e2.compress(p))
    p = d2.decompress(b"")
    if p: out.write(e2.compress(p))
    out.write(e2.flush()); out.close()
    gc.collect(); print("after reenc traced MiB", tracemalloc.get_traced_memory()[1]/1048576)
    # header
    h.password = "new"
    out2 = open(tdp/"h.bin","wb"); out2.write(src.read_bytes()[:arc.afterheader])
    hp,hl,hc = h.write(out2, arc.afterheader, encoded=True, encrypted=False)
    out2.close()
    gc.collect(); print("after header traced MiB", tracemalloc.get_traced_memory()[1]/1048576)
    tracemalloc.stop()
    arc.close()

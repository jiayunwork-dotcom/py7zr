import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.compressor import AESDecompressor, AESCompressor

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td)
    workdir = tdp/"bigsrc"; workdir.mkdir()
    with (workdir/"m0.bin").open("wb") as f:
        f.write(os.urandom(size))
    src = tdp/"big.7z"
    with py7zr.SevenZipFile(src, "w", password="secret") as ar:
        ar.writeall(workdir, "bigsrc")
    raw_size = src.stat().st_size

    # Simulate full rotate_password memory lifecycle precisely
    tracemalloc.start(3)
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    streams = arc.header.main_streams
    folder = streams.unpackinfo.folders[0]
    packsize = streams.packinfo.packsizes[0]
    # pass 1 verify
    from py7zr.io import NullIO
    from py7zr.properties import get_default_blocksize
    arc.fp.seek(arc.afterheader)
    dec = folder.get_decompressor(packsize, reset=True)
    sink = NullIO(); rem = folder.get_unpack_size(); bs = get_default_blocksize()
    while rem > 0:
        chunk = dec.decompress(arc.fp, min(rem, bs))
        if not chunk: break
        sink.write(chunk); rem -= len(chunk)
    print("after verify MiB:", tracemalloc.get_traced_memory()[1]/1048576)
    # release verify decompressor
    folder.decompressor = None
    del dec
    gc.collect()
    print("after release MiB:", tracemalloc.get_traced_memory()[1]/1048576)
    # pass 2 reencrypt to real file
    out = open(tdp/"o.bin","wb")
    d2 = AESDecompressor(folder.coders[0]["properties"], "secret")
    e2 = AESCompressor("new")
    arc.fp.seek(arc.afterheader); r2 = packsize
    while r2:
        d = arc.fp.read(min(1<<20, r2)); r2 -= len(d)
        p = d2.decompress(d)
        if p: out.write(e2.compress(p))
    p = d2.decompress(b"")
    if p: out.write(e2.compress(p))
    out.write(e2.flush()); out.close()
    print("after reenc peak MiB:", tracemalloc.get_traced_memory()[1]/1048576)
    tracemalloc.stop()
    arc.close()

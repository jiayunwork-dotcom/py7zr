import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc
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
    raw = src.read_bytes()
    import io
    arc = py7zr.SevenZipFile(io.BytesIO(raw), password="secret")
    folder = arc.header.main_streams.unpackinfo.folders[0]
    packsize = arc.header.main_streams.packinfo.packsizes[0]
    tracemalloc.start(5)
    fp = io.BytesIO(raw); fp.seek(arc.afterheader)
    dec = AESDecompressor(folder.coders[0]["properties"], "secret")
    enc = AESCompressor("new")
    out = io.FileIO(tdp/"out.bin", "wb")  # file sink, not accumulating BytesIO
    rem = packsize
    while rem:
        d = fp.read(min(1<<20, rem)); rem -= len(d)
        p = dec.decompress(d)
        if p: out.write(enc.compress(p))
    p = dec.decompress(b"")
    if p: out.write(enc.compress(p))
    out.write(enc.flush())
    cur, peak = tracemalloc.get_traced_memory()
    print("file-sink AES-only peak MiB:", peak/1048576)
    snap = tracemalloc.take_snapshot()
    for s in snap.statistics("traceback")[:8]:
        print(s)
        for line in s.traceback.format():
            print("   ", line)
    tracemalloc.stop()
    arc.close()

import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.io import NullIO
from py7zr.helpers import calculate_crc32
from py7zr.properties import get_default_blocksize

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td)
    workdir = tdp/"bigsrc"; workdir.mkdir()
    with (workdir/"m0.bin").open("wb") as f:
        f.write(os.urandom(size))
    src = tdp/"big.7z"
    with py7zr.SevenZipFile(src, "w", password="secret") as ar:
        ar.writeall(workdir, "bigsrc")

    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    streams = arc.header.main_streams
    folder = streams.unpackinfo.folders[0]
    packsize = streams.packinfo.packsizes[0]
    out_size = folder.get_unpack_size()
    arc.fp.seek(arc.afterheader)
    tracemalloc.start(3)
    dec = folder.get_decompressor(packsize, reset=True)
    sink = NullIO()
    rem = out_size
    bs = get_default_blocksize()
    while rem > 0:
        chunk = dec.decompress(arc.fp, min(rem, bs))
        if not chunk: break
        sink.write(chunk); rem -= len(chunk)
    cur, peak = tracemalloc.get_traced_memory()
    print("verify pass peak MiB:", peak/1048576)
    snap = tracemalloc.take_snapshot()
    for s in snap.statistics("lineno")[:6]:
        print(s)
    tracemalloc.stop()
    arc.close()

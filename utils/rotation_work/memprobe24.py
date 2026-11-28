import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc, lzma, io
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.archiveinfo import SignatureHeader, HeaderStreamsInfo

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")
    raw = src.read_bytes()
    sig = SignatureHeader.retrieve(io.BytesIO(raw))
    start = 32+sig.nextheaderofs
    buf = io.BytesIO(raw[start:start+sig.nextheadersize]); buf.read(1)
    hs = HeaderStreamsInfo.retrieve(buf)
    f = hs.unpackinfo.folders[0]
    print("header folder coders:", [c["method"].hex() for c in f.coders], "unpack", f.unpacksizes)
    # original decoder
    tracemalloc.start(1)
    f.password="secret"
    fp = io.BytesIO(raw); fp.seek(32+hs.packinfo.packpos)
    dec = f.get_decompressor(hs.packinfo.packsizes[0])
    print("default header decoder peak MiB", tracemalloc.get_traced_memory()[1]/1048576)
    out = b""; rem = f.unpacksizes[-1]
    while rem:
        c = dec.decompress(fp, rem); out += c; rem -= len(c)
    print("decoded bytes", len(out), "first", hex(out[0]))
    tracemalloc.stop()

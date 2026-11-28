import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, lzma, io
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
    packsize = hs.packinfo.packsizes[0]
    payload = raw[32+hs.packinfo.packpos:32+hs.packinfo.packpos+packsize]
    # default decode (reference)
    fp = io.BytesIO(raw); fp.seek(32+hs.packinfo.packpos)
    f.password="secret"
    dec = f.get_decompressor(packsize)
    ref = b""; rem = f.unpacksizes[-1]
    while rem:
        c = dec.decompress(fp, rem); ref += c; rem -= len(c)
    # small-dict raw decode of the same LZMA2 stream
    for dictbits in [1<<16, 1<<18, 1<<20]:
        try:
            d = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": dictbits}])
            got = d.decompress(payload)
            print(f"dict {dictbits:>8}: match={got==ref} len={len(got)}")
        except Exception as e:
            print(f"dict {dictbits:>8}: FAIL {type(e).__name__} {e}")

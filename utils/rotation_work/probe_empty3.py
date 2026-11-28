import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.compressor import SevenZipDecompressor
from py7zr.properties import get_default_blocksize

with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    (wd/"e1").write_bytes(b""); (wd/"e2").write_bytes(b"")
    src = tdp/"src.7z"
    with py7zr.SevenZipFile(src,"w",password="secret", header_encryption=True) as ar:
        ar.writeall(wd,"s")
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    ms = arc.header.main_streams; f = ms.unpackinfo.folders[0]
    ps = ms.packinfo.packsizes[0]
    arc.fp.seek(arc.afterheader + ms.packinfo.packpos)
    dec = SevenZipDecompressor(f.coders, ps, f.unpacksizes, f.crc, "secret", blocksize=65536)
    print("packsize", ps, "unpacksizes", f.unpacksizes, "total", f.get_unpack_size())
    for i in range(5):
        pos = arc.fp.tell(); con = dec.consumed
        out = dec.decompress(arc.fp, get_default_blocksize())
        print(f"call {i}: fp {pos}->{arc.fp.tell()} consumed {con}->{dec.consumed} out {len(out)}")
        if dec.consumed >= ps: break
    # wrong password
    arc2 = py7zr.SevenZipFile(src.open("rb"), password="wrong")
    f2 = arc2.header.main_streams.unpackinfo.folders[0]
    arc2.fp.seek(arc2.afterheader + ms.packinfo.packpos)
    dec2 = SevenZipDecompressor(f2.coders, ps, f2.unpacksizes, f2.crc, "wrong", blocksize=65536)
    try:
        for i in range(5):
            pos = arc2.fp.tell()
            out = dec2.decompress(arc2.fp, get_default_blocksize())
            print(f"wrongpw call {i}: fp->{arc2.fp.tell()} consumed->{dec2.consumed} out {len(out)}")
            if dec2.consumed >= ps: break
    except Exception as e:
        print("wrong pw raised:", type(e).__name__, e)

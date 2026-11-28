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
    for label, pw in [("correct","secret"), ("wrong","wrong")]:
        arc = py7zr.SevenZipFile(src.open("rb"), password=pw)
        ms = arc.header.main_streams; f = ms.unpackinfo.folders[0]
        ps = ms.packinfo.packsizes[0]
        arc.fp.seek(arc.afterheader + ms.packinfo.packpos)
        dec = SevenZipDecompressor(f.coders, ps, f.unpacksizes, f.crc, pw, blocksize=65536)
        print(f"--- {label}: packsize={ps}")
        for i in range(6):
            pos = arc.fp.tell(); con = dec.consumed
            try:
                out = dec.decompress(arc.fp, get_default_blocksize())
                print(f" call{i}: fp {pos}->{arc.fp.tell()} consumed {con}->{dec.consumed} out={len(out)}")
            except Exception as e:
                print(f" call{i}: fp {pos}->{arc.fp.tell()} consumed {con}->{dec.consumed} RAISED {type(e).__name__}: {e}")
                break
        arc.close()

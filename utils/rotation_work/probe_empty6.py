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
    h = arc.header; ms = h.main_streams; f = ms.unpackinfo.folders[0]
    ps = ms.packinfo.packsizes[0]; total = f.get_unpack_size()
    dec = SevenZipDecompressor(f.coders, ps, f.unpacksizes, f.crc, "secret", blocksize=65536)
    produced=0; block_size=get_default_blocksize()
    it=0
    while dec.consumed < ps:
        it+=1
        pos = arc.fp.tell()
        chunk=None
        if produced < total:
            try:
                chunk = dec.decompress(arc.fp, block_size)
            except EOFError:
                if total != 0 or dec.consumed < ps:
                    raise
                chunk=b""
        else:
            chunk=b""
            arc.fp.read(min(ps-dec.consumed, block_size))
        no_progress = (arc.fp.tell()==pos and dec.consumed < ps)
        print(f"it{it}: after consumed={dec.consumed} fp_moved={arc.fp.tell()!=pos} no_progress={no_progress} chunk={0 if chunk is None else len(chunk)}")
        if no_progress:
            print("would raise")
            break
        if not chunk:
            continue
    print("done iterations", it, "consumed", dec.consumed)

import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.compressor import SevenZipDecompressor
from py7zr.properties import get_default_blocksize
from py7zr.rotation import _folder_pack_position
from py7zr.io import NullIO

with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    (wd/"e1").write_bytes(b""); (wd/"e2").write_bytes(b"")
    src = tdp/"src.7z"
    with py7zr.SevenZipFile(src,"w",password="secret", header_encryption=True) as ar:
        ar.writeall(wd,"s")
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    h = arc.header; ms = h.main_streams; f = ms.unpackinfo.folders[0]
    ps = ms.packinfo.packsizes[0]
    print("total_unpack_size:", f.get_unpack_size(), "unpacksizes:", f.unpacksizes)
    dec = SevenZipDecompressor(f.coders, ps, f.unpacksizes, f.crc, "secret", blocksize=65536)
    print("initial consumed:", dec.consumed, "packsize", ps)
    # emulate loop
    produced = 0; total = f.get_unpack_size(); block_size=get_default_blocksize()
    iteration = 0
    while dec.consumed < ps:
        iteration += 1
        pos = arc.fp.tell()
        if produced < total:
            try:
                chunk = dec.decompress(arc.fp, block_size)
            except EOFError:
                print("EOFError: total", total, "consumed", dec.consumed, "packsize", ps,
                      "condition total!=0:", total!=0, "consumed<pack:", dec.consumed<ps)
                if total != 0 or dec.consumed < ps:
                    raise
                chunk=b""
        if arc.fp.tell()==pos and dec.consumed < ps:
            print("NO PROGRESS at iteration", iteration)
        if not chunk:
            print("continue; consumed now", dec.consumed)
            if iteration > 3: break
    print("loop ended, iterations", iteration)

import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.compressor import AESDecompressor, AESCompressor, SevenZipDecompressor
from py7zr.io import NullIO, Buffer
from py7zr.properties import get_default_blocksize

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m0.bin").open("wb") as fp: fp.write(os.urandom(size))
    with (wd/"m1.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    folder = arc.header.main_streams.unpackinfo.folders[0]
    ps = arc.header.main_streams.packinfo.packsizes[0]
    tracemalloc.start(1)
    dec = SevenZipDecompressor(folder.coders, ps, folder.unpacksizes, folder.crc, "secret")
    gc.collect(); print("decoder MiB", tracemalloc.get_traced_memory()[1]/1048576)
    # AES objects used in pass 2
    ad = AESDecompressor(folder.coders[0]["properties"], "secret")
    ac = AESCompressor("new")
    gc.collect(); print("+AES objects MiB", tracemalloc.get_traced_memory()[1]/1048576)
    print("  AES block size", get_default_blocksize())
    # Buffer sizes
    print("  AESDec buf cap", ad.buf._buf.__len__() if hasattr(ad.buf,'_buf') else '?')
    print("  AESCmp buf cap", ac.buf._buf.__len__() if hasattr(ac.buf,'_buf') else '?')
    tracemalloc.stop(); arc.close()

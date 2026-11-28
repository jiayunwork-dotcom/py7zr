import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc, lzma
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.properties import FILTER_LZMA, FILTER_LZMA2, FILTER_CRYPTO_AES256_SHA256

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret", header_encryption=True) as ar: ar.writeall(wd,"s")
    raw = src.read_bytes()

    # Simulate rotation header write with a small-dict filter
    tracemalloc.start(3)
    arc = py7zr.SevenZipFile(pathlib.Path(src).open("rb"), password="secret")
    h = arc.header; after = arc.afterheader
    print("after open MiB", tracemalloc.get_traced_memory()[1]/1048576)
    h.password="new"
    # manually build bounded filters: keep AES, cap lzma dict
    bounded = [{"id": FILTER_LZMA2, "dict_size": 1<<16}, {"id": FILTER_CRYPTO_AES256_SHA256}]
    out = open(tdp/"o","wb"); out.write(raw[:after])
    from py7zr.archiveinfo import Header
    hp, hc = h._encode_header(out, after, bounded)
    gc.collect(); print("after bounded header encode MiB", tracemalloc.get_traced_memory()[1]/1048576)
    tracemalloc.stop(); arc.close()

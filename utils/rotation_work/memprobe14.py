import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, resource, gc
sys.path.insert(0, "/workspace")
import py7zr

def rss():
    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")
    gc.collect(); base = rss()
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    gc.collect(); print("open RSS delta MiB", (rss()-base)/1024)
    # is there a decompressor built at open?
    f = arc.header.main_streams.unpackinfo.folders[0]
    print("folder.decompressor at open:", f.decompressor)
    arc.close()

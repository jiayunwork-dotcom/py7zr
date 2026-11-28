import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc
sys.path.insert(0, "/workspace")
import py7zr
import py7zr.archiveinfo as ai
import py7zr.compressor as cm

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")

    # instrument Folder.get_decompressor and SevenZipDecompressor
    orig_gd = ai.Folder.get_decompressor
    def gd_wrap(self, packsize, reset=False):
        r = orig_gd(self, packsize, reset)
        gc.collect(); print("get_decompressor called, peak MiB", tracemalloc.get_traced_memory()[1]/1048576)
        return r
    ai.Folder.get_decompressor = gd_wrap
    tracemalloc.start(1)
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    print("end open peak MiB", tracemalloc.get_traced_memory()[1]/1048576)
    tracemalloc.stop(); arc.close()

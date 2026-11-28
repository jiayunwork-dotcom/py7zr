import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc
sys.path.insert(0, "/workspace")
import py7zr
from py7zr import rotation as rotmod

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")
    dst = tdp/"rot.7z"
    tracemalloc.start(3)
    print("start MiB", tracemalloc.get_traced_memory()[1]/1048576)
    # patch SevenZipFile open to report
    import py7zr.py7zr as pmod
    orig_init = pmod.SevenZipFile.__init__
    def initwrap(self, *a, **k):
        orig_init(self, *a, **k)
        gc.collect(); print("after SevenZipFile open MiB", tracemalloc.get_traced_memory()[1]/1048576)
    pmod.SevenZipFile.__init__ = initwrap
    orig_v = rotmod._verify_folder
    def vwrap(*a, **k):
        orig_v(*a, **k); gc.collect(); print("after verify MiB", tracemalloc.get_traced_memory()[1]/1048576)
    rotmod._verify_folder = vwrap
    orig_re = rotmod._reencrypt_folder
    def rwrap(*a, **k):
        r = orig_re(*a, **k); gc.collect(); print("after reenc MiB", tracemalloc.get_traced_memory()[1]/1048576); return r
    rotmod._reencrypt_folder = rwrap
    orig_h = rotmod._reencrypt_header
    def hwrap(*a, **k):
        r = orig_h(*a, **k); gc.collect(); print("after header MiB", tracemalloc.get_traced_memory()[1]/1048576); return r
    rotmod._reencrypt_header = hwrap
    rotmod.rotate_password(src, dst, "secret", "new")
    gc.collect(); print("end peak MiB", tracemalloc.get_traced_memory()[1]/1048576)
    tracemalloc.stop()

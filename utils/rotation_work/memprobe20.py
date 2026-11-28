import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os, tracemalloc, gc
sys.path.insert(0, "/workspace")
import py7zr
from py7zr import rotation as rotmod

size = 64*1024*1024
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    with (wd/"m0.bin").open("wb") as fp: fp.write(os.urandom(size))
    with (wd/"m1.bin").open("wb") as fp: fp.write(os.urandom(size))
    src = tdp/"b.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar: ar.writeall(wd,"s")
    dst = tdp/"rot.7z"
    tracemalloc.start(3)
    def mk(name):
        orig = getattr(rotmod, name)
        def wrap(*a, **k):
            r = orig(*a, **k); gc.collect()
            print(f"after {name} peak MiB", tracemalloc.get_traced_memory()[1]/1048576)
            return r
        return wrap
    rotmod._verify_folder = mk("_verify_folder")
    rotmod._reencrypt_folder = mk("_reencrypt_folder")
    rotmod._reencrypt_header = mk("_reencrypt_header")
    rotmod.rotate_password(src, dst, "secret", "new")
    gc.collect(); print("FINAL peak MiB", tracemalloc.get_traced_memory()[1]/1048576)
    tracemalloc.stop()

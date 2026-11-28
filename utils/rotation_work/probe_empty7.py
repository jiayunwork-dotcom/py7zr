import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, traceback
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.rotation import rotate_password

with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    (wd/"e1").write_bytes(b""); (wd/"e2").write_bytes(b"")
    src = tdp/"src.7z"
    with py7zr.SevenZipFile(src,"w",password="secret", header_encryption=True) as ar:
        ar.writeall(wd,"s")
    dst = tdp/"rot.7z"
    try:
        rotate_password(src, dst, "secret", "new")
        print("OK")
    except Exception:
        traceback.print_exc()

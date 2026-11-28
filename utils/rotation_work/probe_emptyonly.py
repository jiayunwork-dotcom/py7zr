import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.rotation import rotate_password

with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    (wd/"e1").write_bytes(b""); (wd/"e2").write_bytes(b"")
    src = tdp/"src.7z"
    with py7zr.SevenZipFile(src,"w",password="secret", header_encryption=True) as ar:
        ar.writeall(wd,"s")
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    ms = arc.header.main_streams
    print("main_streams:", ms is not None)
    if ms:
        print("numfolders:", ms.unpackinfo.numfolders if ms.unpackinfo else None,
              "numstreams:", ms.packinfo.numstreams, "packsizes:", ms.packinfo.packsizes)
    arc.close()
    dst = tdp/"rot.7z"
    try:
        rotate_password(src, dst, "secret", "new")
        print("rotation succeeded; dst exists:", dst.exists())
        with py7zr.SevenZipFile(dst,"r",password="new") as ar:
            print("names:", ar.namelist(), "header_enc:", ar.header.header_encryption)
    except Exception as e:
        print("rotation raised:", type(e).__name__, e)
        print("dst exists:", dst.exists())

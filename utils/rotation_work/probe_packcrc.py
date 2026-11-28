import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.rotation import rotate_password

CANARY = b"PACKCRC-CANARY-" + b"x"*5000
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    (wd/"a").write_bytes(CANARY)
    src = tdp/"src.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar:
        ar.writeall(wd,"s")
    with py7zr.SevenZipFile(src.open("rb"), password="secret") as ar:
        pi = ar.header.main_streams.packinfo
        print("source pack digestdefined:", pi.digestdefined, "crcs:", [hex(c) for c in pi.crcs])
    dst = tdp/"rot.7z"
    rotate_password(src, dst, "secret", "new")
    with py7zr.SevenZipFile(dst.open("rb"), password="new") as ar:
        pi = ar.header.main_streams.packinfo
        print("rotated pack digestdefined:", pi.digestdefined, "crcs:", [hex(c) for c in pi.crcs])
        # SevenZipFile.test() validates packed-stream CRCs
        result = ar.test()
        print("SevenZipFile.test() ->", result)

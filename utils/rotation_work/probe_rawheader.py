import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, io
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.rotation import rotate_password
from py7zr.archiveinfo import SignatureHeader

CANARY = b"PLAINTEXT-CANARY-0123456789"*32
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    (wd/"a").write_bytes(CANARY)
    src = tdp/"src.7z"
    ar = py7zr.SevenZipFile(src,"w",password="secret")
    ar.set_encoded_header_mode(False)  # raw, non-encoded header
    ar.writeall(wd,"s")
    ar.close()
    raw = src.read_bytes()
    sig = SignatureHeader.retrieve(io.BytesIO(raw))
    print("source next-header first byte:", raw[32+sig.nextheaderofs], "(0x01 raw header)")
    dst = tdp/"rot.7z"
    rotate_password(src, dst, "secret", "new")
    nraw = dst.read_bytes()
    nsig = SignatureHeader.retrieve(io.BytesIO(nraw))
    print("rotated next-header first byte:", nraw[32+nsig.nextheaderofs])
    with py7zr.SevenZipFile(dst,"r",password="new") as ar2:
        f = py7zr.io.HashIOFactory(); ar2.extractall(factory=f)
        print("extract ok:", list(f.products.keys()))

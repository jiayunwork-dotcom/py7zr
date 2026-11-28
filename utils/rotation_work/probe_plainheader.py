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
    (wd/"empty").write_bytes(b"")
    # encrypted data folders, but plain ENCODED header (default mode)
    src = tdp/"src.7z"
    with py7zr.SevenZipFile(src,"w",password="secret") as ar:
        ar.writeall(wd,"s")
    raw = src.read_bytes()
    sig = SignatureHeader.retrieve(io.BytesIO(raw))
    print("source next-header first byte:", raw[32+sig.nextheaderofs], "(0x17 encoded, not encrypted header)")
    dst = tdp/"rot.7z"
    rotate_password(src, dst, "secret", "new")
    nraw = dst.read_bytes()
    nsig = SignatureHeader.retrieve(io.BytesIO(nraw))
    print("rotated next-header first byte:", nraw[32+nsig.nextheaderofs])
    with py7zr.SevenZipFile(dst,"r",password="new") as ar:
        f = py7zr.io.HashIOFactory(); ar.extractall(factory=f)
        print("extract ok:", {k:v.hash.hexdigest()[:12] for k,v in f.products.items()})
    # old password still fails
    try:
        with py7zr.SevenZipFile(dst,"r",password="secret") as ar:
            ar.extractall(factory=py7zr.io.NullIOFactory())
        print("OLD PW ACCEPTED - BAD")
    except Exception as e:
        print("old pw rejected:", type(e).__name__)

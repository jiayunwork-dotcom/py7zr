import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, io, tempfile
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.rotation import rotate_password
from py7zr.archiveinfo import SignatureHeader
from py7zr.helpers import calculate_crc32

data = pathlib.Path("/workspace/tests/data/encrypted_3.7z")
srcraw = data.read_bytes()
ssig = SignatureHeader.retrieve(io.BytesIO(srcraw))
print("SRC file size", len(srcraw), "afterheader 32, nextheaderofs", ssig.nextheaderofs, "size", ssig.nextheadersize)
print("  -> header abs start", 32 + ssig.nextheaderofs, "end", 32 + ssig.nextheaderofs + ssig.nextheadersize)

with tempfile.TemporaryDirectory() as td:
    dst = pathlib.Path(td) / "rot.7z"
    rotate_password(data, dst, "secret", "newsecret")
    raw = dst.read_bytes()
    print("DST file size", len(raw))
    sig = SignatureHeader.retrieve(io.BytesIO(raw))
    print("DST nextheaderofs", sig.nextheaderofs, "size", sig.nextheadersize)
    hs_abs = 32 + sig.nextheaderofs
    print("  -> header abs start", hs_abs, "end", hs_abs + sig.nextheadersize)
    hdr = raw[hs_abs:hs_abs+sig.nextheadersize]
    print("  stored crc match:", sig.nextheadercrc == calculate_crc32(hdr), "first byte", hdr[0] if hdr else None)
    # what is between data end and header?
    print("  bytes 32..40:", raw[32:40].hex())

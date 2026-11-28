import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, io, tempfile
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.rotation import rotate_password
from py7zr.archiveinfo import SignatureHeader

data = pathlib.Path("/workspace/tests/data/encrypted_3.7z")
srcraw = data.read_bytes()
ssig = SignatureHeader.retrieve(io.BytesIO(srcraw))
s_hs = srcraw[32+ssig.nextheaderofs:32+ssig.nextheaderofs+ssig.nextheadersize]
with tempfile.TemporaryDirectory() as td:
    dst = pathlib.Path(td) / "rot.7z"
    rotate_password(data, dst, "secret", "newsecret")
    raw = dst.read_bytes()
    sig = SignatureHeader.retrieve(io.BytesIO(raw))
    d_hs = raw[32+sig.nextheaderofs:32+sig.nextheaderofs+sig.nextheadersize]
print("SRC:", s_hs.hex())
print("DST:", d_hs.hex())
print("SRC len", len(s_hs), "DST len", len(d_hs))

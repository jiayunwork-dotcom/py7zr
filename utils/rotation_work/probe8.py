import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, io, tempfile
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.rotation import rotate_password
from py7zr.archiveinfo import SignatureHeader, HeaderStreamsInfo

data = pathlib.Path("/workspace/tests/data/encrypted_3.7z")
with tempfile.TemporaryDirectory() as td:
    dst = pathlib.Path(td) / "rot.7z"
    rotate_password(data, dst, "secret", "newsecret")
    raw = dst.read_bytes()
    sig = SignatureHeader.retrieve(io.BytesIO(raw))
    hs_abs = 32 + sig.nextheaderofs
    buf = io.BytesIO(raw[hs_abs:hs_abs+sig.nextheadersize])
    pid = buf.read(1)
    hs = HeaderStreamsInfo.retrieve(buf)
    folder = hs.unpackinfo.folders[0]
    folder.password = "newsecret"
    packsize = hs.packinfo.packsizes[0]
    src_start = 32 + hs.packinfo.packpos
    fp = io.BytesIO(raw)
    fp.seek(src_start)
    dec = folder.get_decompressor(packsize)
    out = b""
    target = folder.unpacksizes[-1]
    remaining = target
    while remaining > 0:
        before = len(out), dec.consumed
        chunk = dec.decompress(fp, remaining)
        out += chunk
        remaining = target - len(out)
        if (len(out), dec.consumed) == before:
            print("stalled; got", len(out), "of", target)
            break
    print("decoded header bytes:", len(out), "first byte:", hex(out[0]) if out else None)
    print("tail:", out[-20:].hex())

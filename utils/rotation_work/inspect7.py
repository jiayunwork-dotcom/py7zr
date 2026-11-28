import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, io, tempfile
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.archiveinfo import SignatureHeader, HeaderStreamsInfo

with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td)
    src = tdp / "src"; src.mkdir()
    (src / "a.txt").write_bytes(b"hello world " * 100)
    target = tdp / "target.7z"
    with py7zr.SevenZipFile(target, mode="w", password="test123", header_encryption=True) as ar:
        ar.writeall(src, arcname="src")
    raw = target.read_bytes()
    sig = SignatureHeader.retrieve(io.BytesIO(raw))
    start = 32 + sig.nextheaderofs
    buf = io.BytesIO(raw[start:start+sig.nextheadersize])
    pid = buf.read(1)
    print("pid", pid.hex())
    hs = HeaderStreamsInfo.retrieve(buf)
    for f in hs.unpackinfo.folders:
        print("header folder coders:", [(c["method"].hex(), len(c["properties"] or b"")) for c in f.coders], "unpacksizes", f.unpacksizes)
    print("pack sizes", hs.packinfo.packsizes, "packpos", hs.packinfo.packpos)

    # also an encoded-but-not-encrypted header
    target2 = tdp / "target2.7z"
    with py7zr.SevenZipFile(target2, mode="w", password="test123") as ar:
        ar.writeall(src, arcname="src")  # default encoded header mode, no header encryption
    raw2 = target2.read_bytes()
    sig2 = SignatureHeader.retrieve(io.BytesIO(raw2))
    start2 = 32 + sig2.nextheaderofs
    buf2 = io.BytesIO(raw2[start2:start2+sig2.nextheadersize])
    pid2 = buf2.read(1)
    print("plain-encoded pid", pid2.hex())
    hs2 = HeaderStreamsInfo.retrieve(buf2)
    for f in hs2.unpackinfo.folders:
        print("header folder coders:", [(c["method"].hex(), len(c["properties"] or b"")) for c in f.coders])

import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, io, tempfile
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.archiveinfo import SignatureHeader, HeaderStreamsInfo

raw = pathlib.Path("/workspace/tests/data/encrypted_3.7z").read_bytes()
sig = SignatureHeader.retrieve(io.BytesIO(raw))
start = 32 + sig.nextheaderofs
buf = io.BytesIO(raw[start:start+sig.nextheadersize])
buf.read(1)
hs = HeaderStreamsInfo.retrieve(buf)
f = hs.unpackinfo.folders[0]
print("SRC header folder coders:", [c["method"].hex() for c in f.coders])
print("SRC header folder unpacksizes after full parse:", f.unpacksizes)

with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); src = tdp/"src"; src.mkdir()
    (src/"a").write_bytes(b"x"*100)
    t = tdp/"t.7z"
    with py7zr.SevenZipFile(t, "w", password="p", header_encryption=True) as ar:
        ar.writeall(src, "src")
    raw2 = t.read_bytes()
    sig2 = SignatureHeader.retrieve(io.BytesIO(raw2))
    s2 = 32+sig2.nextheaderofs
    buf2 = io.BytesIO(raw2[s2:s2+sig2.nextheadersize]); buf2.read(1)
    hs2 = HeaderStreamsInfo.retrieve(buf2)
    f2 = hs2.unpackinfo.folders[0]
    print("py7zr header folder coders:", [c["method"].hex() for c in f2.coders])
    print("py7zr header folder unpacksizes:", f2.unpacksizes)

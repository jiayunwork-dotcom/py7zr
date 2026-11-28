import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, io, tempfile
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.archiveinfo import SignatureHeader

with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td)
    src = tdp / "src"
    src.mkdir()
    (src / "a.txt").write_bytes(b"hello world " * 100)
    (src / "empty.bin").write_bytes(b"")
    target = tdp / "target.7z"
    with py7zr.SevenZipFile(target, mode="w", password="test123", header_encryption=True) as ar:
        ar.writeall(src, arcname="src")
    raw = target.read_bytes()
    sig = SignatureHeader.retrieve(io.BytesIO(raw))
    print("size", len(raw), "next header first byte:", raw[32 + sig.nextheaderofs])
    arc = py7zr.SevenZipFile(io.BytesIO(raw), password="test123")
    h = arc.header
    print("has header_encryption attr:", hasattr(h, "header_encryption"), getattr(h, "header_encryption", None))
    ms = h.main_streams
    for i, f in enumerate(ms.unpackinfo.folders):
        print(" data folder", i, [c["method"].hex() for c in f.coders], f.unpacksizes, "proplen", [len(c["properties"] or b"") for c in f.coders])
    print(" files", [(x.filename, x.emptystream, x.crc32) for x in arc.list()])
    arc.close()

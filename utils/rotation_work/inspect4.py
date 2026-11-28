import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, io
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.archiveinfo import SignatureHeader
from py7zr.helpers import calculate_crc32
from py7zr.properties import PROPERTY

p = pathlib.Path("/workspace/tests/data/encrypted_4.7z")
raw = p.read_bytes()
print("total size", len(raw))
sig = SignatureHeader.retrieve(io.BytesIO(raw))
print("nextheaderofs", sig.nextheaderofs, "nextheadersize", sig.nextheadersize, "crc ok", sig.nextheadercrc == calculate_crc32(raw[32+sig.nextheaderofs:32+sig.nextheaderofs+sig.nextheadersize]))
start = 32 + sig.nextheaderofs
nb = raw[start:start+sig.nextheadersize]
print("first byte of next header:", nb[0], "(ENCODED_HEADER=0x17, HEADER=0x01)")
for pw in ["secret", "test123", "123", "password"]:
    try:
        arc = py7zr.SevenZipFile(io.BytesIO(raw), password=pw)
        h = arc.header
        print("opened with", repr(pw))
        ui = h.main_streams.unpackinfo
        for i, f in enumerate(ui.folders):
            print("  data folder", i, [c["method"].hex() for c in f.coders])
        arc.close()
        break
    except Exception as e:
        print(repr(pw), "->", type(e).__name__, e)

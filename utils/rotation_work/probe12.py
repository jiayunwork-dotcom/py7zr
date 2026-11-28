import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import sys, io
sys.path.insert(0, "/workspace")
from py7zr.archiveinfo import HeaderStreamsInfo

dst = bytes.fromhex("170681c0010980c000070b0100022406f1070112530fe038088c06a3d1217b2f5b606580471023030101055d0010000001000c80df0a01e8488c9c0000")
buf = io.BytesIO(dst)
pid = buf.read(1)
try:
    hs = HeaderStreamsInfo.retrieve(buf)
    print("parsed OK tell", buf.tell(), "of", len(dst))
except Exception as e:
    print("FAIL at tell", buf.tell(), ":", e)
# Also test HeaderStreamsInfo.write roundtrip directly
import py7zr.archiveinfo as ai
out = io.BytesIO()
hs = HeaderStreamsInfo()
hs.packinfo.packpos = 0
hs.packinfo.numstreams = 1
hs.packinfo.packsizes = [176]
f = ai.Folder()
f.digestdefined = True
f.crc = 0x12345678
f.unpacksizes = [123]
f.coders = [{"method": b"\x06\xf1\x07\x01", "properties": b"x"*18, "numinstreams":1, "numoutstreams":1}]
hs.unpackinfo.folders = [f]
hs.unpackinfo.numfolders = 1
hs.write(out)
print("synthetic write:", out.getvalue().hex())
# parse it back
buf2 = io.BytesIO(out.getvalue())
buf2.read(1)
hs2 = HeaderStreamsInfo.retrieve(buf2)
print("synthetic parse OK, crc", hex(hs2.unpackinfo.folders[0].crc), "digestdef", hs2.unpackinfo.folders[0].digestdefined)

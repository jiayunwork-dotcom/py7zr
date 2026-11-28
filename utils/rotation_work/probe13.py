import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import sys, io
sys.path.insert(0, "/workspace")
from py7zr.archiveinfo import read_boolean

src = bytes.fromhex("170681c0010980b000070b0100022406f107010a53078b3c6190952a979623030101055d0010000001000c80a980de0a01c4e755120000")
dst = bytes.fromhex("170681c0010980c000070b0100022406f1070112530fe038088c06a3d1217b2f5b606580471023030101055d0010000001000c80df0a01e8488c9c0000")
# locate the 0x0a (CRC) byte after coders unpack size 0x0c
for label, blob in [("SRC", src), ("DST", dst)]:
    i = blob.index(b"\x0c")
    print(label, "after 0x0c at", i, ":", blob[i:i+12].hex())
    b = io.BytesIO(blob)
    b.seek(i+1)
    vals = read_boolean(b, 1, checkall=True)
    print("  read_boolean checkall ->", vals, "next byte at tell", b.tell(), "=", hex(b.read(1)[0]))

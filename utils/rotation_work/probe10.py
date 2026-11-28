import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import sys, io
sys.path.insert(0, "/workspace")
from py7zr.archiveinfo import HeaderStreamsInfo

src = bytes.fromhex("170681c0010980b000070b0100022406f107010a53078b3c6190952a979623030101055d0010000001000c80a980de0a01c4e755120000")
dst = bytes.fromhex("170681c0010980b000070b0100022406f1070112530fc41dc7896fc9df7e52190e349e8940d823030101055d0010000001000c80df0000")
for label, blob in [("SRC", src), ("DST", dst)]:
    buf = io.BytesIO(blob)
    pid = buf.read(1)
    print(label, "pid", pid.hex(), "remaining", len(blob)-1)
    try:
        hs = HeaderStreamsInfo.retrieve(buf)
        print("  parsed OK; tell=", buf.tell(), "packsizes", hs.packinfo.packsizes,
              "unpack crcdef", [f.digestdefined for f in hs.unpackinfo.folders],
              "crcs", [f.crc for f in hs.unpackinfo.folders])
    except Exception as e:
        print("  FAIL at tell", buf.tell(), ":", type(e).__name__, e)

import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import sys, io
sys.path.insert(0, "/workspace")
from py7zr.archiveinfo import Folder, read_uint64, read_byte

dst = bytes.fromhex("170681c0010980c000070b0100022406f1070112530fe038088c06a3d1217b2f5b606580471023030101055d0010000001000c80df0a01e8488c9c0000")
b = io.BytesIO(dst)
print("pid", b.read(1).hex())
# PackInfo
print("packinfo pid", b.read(1).hex())
print("packpos", read_uint64(b), "tell", b.tell())
print("numstreams", read_uint64(b), "tell", b.tell())
print("size pid", b.read(1).hex())
print("packsize", read_uint64(b), "tell", b.tell())
pid = b.read(1)
print("after sizes pid", pid.hex(), "tell", b.tell())
# UnpackInfo
print("unpackinfo pid", b.read(1).hex(), "tell", b.tell())
print("folder pid", b.read(1).hex())
print("numfolders", read_uint64(b))
print("external", b.read(1).hex())
f = Folder.retrieve(b)
print("folder parsed, tell", b.tell(), "coders", [(c["method"].hex(), len(c["properties"] or b"")) for c in f.coders])
print("next pid (expect 0c):", b.read(1).hex(), "tell", b.tell())
print("unpacksize", read_uint64(b), "tell", b.tell())
print("next pid (expect 0a):", b.read(1).hex(), "tell", b.tell())

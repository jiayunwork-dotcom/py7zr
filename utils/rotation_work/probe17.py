import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import sys, io
sys.path.insert(0, "/workspace")
from py7zr.archiveinfo import Folder, read_uint64

dst = bytes.fromhex("170681c0010980c000070b0100022406f1070112530fe038088c06a3d1217b2f5b606580471023030101055d0010000001000c80df0a01e8488c9c0000")
# parse the folder from its start
b = io.BytesIO(dst)
b.seek(13)
f = Folder.retrieve(b)
print("after folder tell", b.tell())
print("coders", len(f.coders), "numoutstreams", [c["numoutstreams"] for c in f.coders])
print("unpacksizes on parsed folder:", f.unpacksizes)
# Now mimic _retrieve_coders_info: it reads one uint64 per coder outstream
b2 = io.BytesIO(dst)
b2.seek(50)
print("pid", b2.read(1).hex())
for c in f.coders:
    for _ in range(c["numoutstreams"]):
        print(" read size", read_uint64(b2), "tell", b2.tell())
print("next pid", b2.read(1).hex())

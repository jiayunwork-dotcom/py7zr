import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import sys, io
sys.path.insert(0, "/workspace")
from py7zr.archiveinfo import UnpackInfo, Folder, read_boolean, read_crcs, read_byte, PROPERTY

dst = bytes.fromhex("170681c0010980c000070b0100022406f1070112530fe038088c06a3d1217b2f5b606580471023030101055d0010000001000c80df0a01e8488c9c0000")
b = io.BytesIO(dst)
b.seek(50)  # right after folder
ui = UnpackInfo()
ui.numfolders = 1
ui.folders = [Folder.retrieve(io.BytesIO(dst[13:50]))]
print("folder coders", ui.folders[0].coders)
try:
    ui._retrieve_coders_info(b)
    print("OK")
except Exception as e:
    print("FAIL tell", b.tell(), e)
    # manually continue
    b.seek(53)
    pid = b.read(1)
    print("pid at 53:", pid.hex())
    if pid == PROPERTY.CRC:
        defined = read_boolean(b, 1, checkall=True)
        print("defined", defined, "tell", b.tell())
        crcs = read_crcs(b, 1)
        print("crcs", [hex(c) for c in crcs], "tell", b.tell())
        print("final pid", b.read(1).hex())

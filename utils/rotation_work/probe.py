import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, io
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.io import NullIO
from py7zr.helpers import calculate_crc32

p = pathlib.Path("/workspace/tests/data/encrypted_1.7z")
arc = py7zr.SevenZipFile(p.open("rb"), password="secret")
ms = arc.header.main_streams
folder = ms.unpackinfo.folders[0]
packsize = ms.packinfo.packsizes[0]
after = arc.afterheader + ms.packinfo.packpos
arc.fp.seek(after)
dec = folder.get_decompressor(packsize)
sizes = ms.substreamsinfo.unpacksizes
crcs = ms.substreamsinfo.digests
crcdefs = ms.substreamsinfo.digestsdefined
sink = NullIO()
ok = True
for j, sz in enumerate(sizes):
    crc = 0
    remaining = sz
    while remaining > 0:
        chunk = dec.decompress(arc.fp, min(remaining, 1 << 20))
        if not chunk:
            break
        sink.write(chunk)
        crc = calculate_crc32(chunk, crc)
        remaining -= len(chunk)
    print("substream", j, "want", sz, "got crc", hex(crc), "stored", hex(crcs[j]), "def", crcdefs[j], "match", crc == crcs[j])
print("folder crc attr:", hex(folder.crc) if folder.crc is not None else None, "check_crc:", dec.check_crc())
# wrong password
arc2 = py7zr.SevenZipFile(p.open("rb"), password="wrong")
folder2 = arc2.header.main_streams.unpackinfo.folders[0]
arc2.fp.seek(after)
dec2 = folder2.get_decompressor(packsize)
try:
    out = b""
    remaining = sizes[0]
    while remaining > 0:
        chunk = dec2.decompress(arc2.fp, min(remaining, 1 << 20))
        if not chunk:
            print("no progress with wrong password; remaining", remaining)
            break
        out += chunk
        remaining -= len(chunk)
    print("wrong pw produced", len(out), "bytes, crc", hex(calculate_crc32(out)), "vs stored", hex(crcs[0]))
except Exception as e:
    print("wrong pw raised:", type(e).__name__, e)

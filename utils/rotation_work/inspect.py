import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.properties import COMPRESSION_METHOD

data = pathlib.Path("/workspace/tests/data")
for name in ["encrypted_1.7z","encrypted_2.7z","encrypted_3.7z","encrypted_4.7z","encrypted_5.7z","encrypted_6.7z"]:
    p = data / name
    print("="*20, name, p.stat().st_size)
    arc = None
    for pw in ["secret", "password", "test123", "123"]:
        try:
            arc = py7zr.SevenZipFile(p.open("rb"), password=pw)
            print("  opened with password:", pw)
            break
        except Exception as e:
            print("  pw=%r ->" % pw, type(e).__name__, e)
    if arc is None:
        continue
    h = arc.header
    print("  header_encryption attr:", getattr(h, "header_encryption", "<missing>"))
    ms = h.main_streams
    if ms is not None:
        pi = ms.packinfo
        print("  pack: numstreams=", pi.numstreams, "sizes=", pi.packsizes, "crcdef=", pi.digestdefined)
        for i, f in enumerate(ms.unpackinfo.folders):
            methods = [c["method"].hex() for c in f.coders]
            print(f"   folder[{i}] solid={f.solid} crcdef={f.digestdefined} unpacksizes={f.unpacksizes} coders={methods} proplens={[len(c['properties']) if c['properties'] else 0 for c in f.coders]}")
        si = ms.substreamsinfo
        print("  sub: num_per_folder=", si.num_unpackstreams_folders, "digestdefined=", si.digestsdefined)
    print("  files:", [(f.get("filename"), f["emptystream"]) for f in h.files_info.files])
    arc.close()

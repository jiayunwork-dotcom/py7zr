import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile
sys.path.insert(0, "/workspace")
import py7zr

with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td); wd = tdp/"s"; wd.mkdir()
    (wd/"e1").write_bytes(b""); (wd/"e2").write_bytes(b"")
    src = tdp/"src.7z"
    with py7zr.SevenZipFile(src,"w",password="secret", header_encryption=True) as ar:
        ar.writeall(wd,"s")
    arc = py7zr.SevenZipFile(src.open("rb"), password="secret")
    ms = arc.header.main_streams
    si = ms.substreamsinfo
    print("num_unpackstreams_folders:", si.num_unpackstreams_folders)
    print("unpacksizes:", si.unpacksizes)
    print("digestsdefined:", si.digestsdefined, "digests:", si.digests)
    f = ms.unpackinfo.folders[0]
    print("folder digestdefined:", f.digestdefined, "crc:", f.crc, "unpacksizes:", f.unpacksizes, "get_unpack_size:", f.get_unpack_size())
    print("pack digestdefined:", ms.packinfo.digestdefined, "crcs:", ms.packinfo.crcs)
    arc.close()

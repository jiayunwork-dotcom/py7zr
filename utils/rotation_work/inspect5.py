import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, io
sys.path.insert(0, "/workspace")
import py7zr

p = pathlib.Path("/workspace/tests/data/filename_encryption.7z")
arc = py7zr.SevenZipFile(io.BytesIO(p.read_bytes()), password="hello")
h = arc.header
print("main_streams:", h.main_streams)
print("files:", [(f.get("filename"), f["emptystream"]) for f in h.files_info.files])
arc.close()

import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os
sys.path.insert(0, "/workspace")
sys.path.insert(0, "/workspace/tests")
from test_password_rotation import _DiskWriteAudit, _make_solid_encrypted, OLD_PASSWORD, NEW_PASSWORD
from py7zr.rotation import rotate_password

with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td)
    workdir = tdp/"work"; workdir.mkdir()
    src = workdir/"src.7z"
    _make_solid_encrypted(src, workdir, OLD_PASSWORD, header_encryption=True)
    dst = workdir/"rotated.7z"
    with _DiskWriteAudit(tdp/"audit") as audit:
        rotate_password(src, dst, OLD_PASSWORD, NEW_PASSWORD)
    print("events:", audit.writable_paths())
    for event in audit.writable_paths():
        opened = pathlib.Path(event[0])
        print("opened:", repr(opened), "resolved parent:", opened.resolve().parent, "workdir:", workdir.resolve())

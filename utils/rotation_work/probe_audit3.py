import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, tempfile, os
sys.path.insert(0, "/workspace")
sys.path.insert(0, "/workspace/tests")
import test_password_rotation as T

with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td)
    workdir = tdp/"work"; workdir.mkdir()
    src = workdir/"src.7z"
    T._make_solid_encrypted(src, workdir, T.OLD_PASSWORD, header_encryption=True)
    dst = workdir/"rotated.7z"
    with T._DiskWriteAudit(tdp/"audit") as audit:
        T.rotate_password(src, dst, T.OLD_PASSWORD, T.NEW_PASSWORD)
    ev = audit.writable_paths()
    print("raw events list:", ev)
    event = ev[0]
    print("event:", repr(event), "len", len(event))
    print("event[0]:", repr(event[0]), "type", type(event[0]))
    print("Path(event[0]):", repr(pathlib.Path(event[0])))

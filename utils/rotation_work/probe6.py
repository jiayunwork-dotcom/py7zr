import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, io, tempfile
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.rotation import rotate_password

data = pathlib.Path("/workspace/tests/data/encrypted_3.7z")
with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td)
    dst = tdp / "rot.7z"
    rotate_password(data, dst, "secret", "newsecret")
    newraw = dst.read_bytes()
    # compare header folder shapes
    for label, raw, pw in [("src", data.read_bytes(), "secret"), ("dst", newraw, "newsecret")]:
        from py7zr.archiveinfo import SignatureHeader, HeaderStreamsInfo
        sig = SignatureHeader.retrieve(io.BytesIO(raw))
        start = 32 + sig.nextheaderofs
        buf = io.BytesIO(raw[start:start+sig.nextheadersize])
        pid = buf.read(1)
        hs = HeaderStreamsInfo.retrieve(buf)
        print(label, "header pid", pid.hex(), "folders",
              [(c["method"].hex(), len(c["properties"] or b"")) for f in hs.unpackinfo.folders for c in f.coders],
              "packsizes", hs.packinfo.packsizes)
    try:
        with py7zr.SevenZipFile(io.BytesIO(newraw), password="newsecret") as ar:
            print("files:", ar.namelist())
            ar.extractall(factory=py7zr.io.NullIOFactory())
            print("extract ok")
    except Exception as e:
        print("FAIL", type(e).__name__, e)

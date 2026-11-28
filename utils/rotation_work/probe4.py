import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, io, tempfile
sys.path.insert(0, "/workspace")
import py7zr

with tempfile.TemporaryDirectory() as td:
    tdp = pathlib.Path(td)
    src = tdp / "src"; src.mkdir()
    (src / "a.txt").write_bytes(b"hello world " * 50)
    target = tdp / "target.7z"
    filters = [{"id": py7zr.FILTER_LZMA}, {"id": py7zr.FILTER_CRYPTO_AES256_SHA256}]
    with py7zr.SevenZipFile(target, "w", password="secret", filters=filters, header_encryption=True) as ar:
        ar.writeall(src, "src")
    raw = target.read_bytes()
    with py7zr.SevenZipFile(io.BytesIO(raw), password="secret") as ar:
        h = ar.header
        after = ar.afterheader
        sh = ar.sig_header
    out = io.BytesIO()
    out.write(raw[:after])  # real skeleton, real afterheader offset
    h.password = "newsecret"
    hp, hl, hc = h.write(out, after, encoded=True, encrypted=True)
    sh.nextheaderofs = hp - after
    sh.calccrc(hl, hc)
    sh.write(out)
    newraw = out.getvalue()
    print("rewritten size", len(newraw), "orig", len(raw))
    try:
        with py7zr.SevenZipFile(io.BytesIO(newraw), password="newsecret") as ar:
            print("readback rewritten ok, files:", ar.namelist())
            ar.extractall(factory=py7zr.io.NullIOFactory())
            print("extract ok")
    except Exception as e:
        print("READBACK FAIL:", type(e).__name__, e)

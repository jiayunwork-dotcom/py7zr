import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, io, tempfile
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.rotation import rotate_password

data = pathlib.Path("/workspace/tests/data")
for name in ["encrypted_1.7z", "encrypted_2.7z", "encrypted_3.7z", "encrypted_5.7z", "encrypted_6.7z"]:
    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)
        dst = tdp / "rot.7z"
        try:
            rotate_password(data / name, dst, "secret", "newsecret")
        except Exception as e:
            print(name, "ROTATE FAILED:", type(e).__name__, e)
            continue
        # new password works
        with py7zr.SevenZipFile(dst, "r", password="newsecret") as ar:
            names_new = ar.namelist()
            factory = py7zr.io.HashIOFactory()
            ar.extractall(factory=factory)
            hashes_new = {k: v.hash.hexdigest() for k, v in factory.products.items()}
        # old password fails
        try:
            with py7zr.SevenZipFile(dst, "r", password="secret") as ar:
                ar.extractall(factory=py7zr.io.NullIOFactory())
            old_ok = "OLD PASSWORD ACCEPTED (!)"
        except Exception as e:
            old_ok = f"old pw rejected: {type(e).__name__}"
        # compare against source extraction
        with py7zr.SevenZipFile((data / name).open("rb"), "r", password="secret") as ar:
            names_src = ar.namelist()
            factory = py7zr.io.HashIOFactory()
            ar.extractall(factory=factory)
            hashes_src = {k: v.hash.hexdigest() for k, v in factory.products.items()}
        print(name, "names match:", names_new == names_src, "content match:", hashes_new == hashes_src, "|", old_ok)

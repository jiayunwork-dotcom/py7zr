import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import sys, io
sys.path.insert(0, "/workspace")
from py7zr.archiveinfo import write_boolean, read_boolean, write_byte
from py7zr.properties import PROPERTY

out = io.BytesIO()
write_byte(out, PROPERTY.CRC)
write_boolean(out, [True], all_defined=True)
print("wrote:", out.getvalue().hex())
out2 = io.BytesIO()
write_byte(out2, PROPERTY.CRC)
write_boolean(out2, [True], all_defined=False)
print("wrote (all_defined=False):", out2.getvalue().hex())

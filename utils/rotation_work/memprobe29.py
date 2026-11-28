import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import sys, io, os
sys.path.insert(0, "/workspace")
from py7zr.compressor import AESDecompressor, AESCompressor

# correctness across many chunk sizes and unaligned tails
for blocksize in [None, 65536, 16384, 4096]:
    enc = AESCompressor("pw", blocksize=blocksize) if blocksize else AESCompressor("pw")
    data = os.urandom(100000) + os.urandom(7)  # unaligned total
    out = io.BytesIO()
    for i in range(0, len(data), 333):
        out.write(enc.compress(data[i:i+333]))
    out.write(enc.flush())
    blob = out.getvalue()
    dec = AESDecompressor(enc.encode_filter_properties(), "pw", blocksize=blocksize) if blocksize else AESDecompressor(enc.encode_filter_properties(), "pw")
    back = b""
    for i in range(0, len(blob), 500):
        back += dec.decompress(blob[i:i+500])
    back += dec.decompress(b"")
    print("blocksize", blocksize, "roundtrip match:", back[:len(data)] == data, "aligned len", len(blob))

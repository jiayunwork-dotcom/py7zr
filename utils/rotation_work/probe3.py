import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import sys, lzma
sys.path.insert(0, "/workspace")
from py7zr.compressor import SevenZipCompressor
from py7zr.properties import FILTER_CRYPTO_AES256_SHA256, FILTER_LZMA, FILTER_LZMA2

for label, filters in [
    ("lzma2 no preset", [{"id": FILTER_LZMA2}, {"id": FILTER_CRYPTO_AES256_SHA256}]),
    ("lzma decoded props", [{"id": FILTER_LZMA, "lc": 3, "lp": 0, "pb": 2, "dict_size": 4096}, {"id": FILTER_CRYPTO_AES256_SHA256}]),
    ("lzma with preset 6", [{"id": FILTER_LZMA, "preset": 6 | lzma.PRESET_EXTREME, "lc": 3, "lp": 0, "pb": 2, "dict_size": 4096}, {"id": FILTER_CRYPTO_AES256_SHA256}]),
    ("aes only", [{"id": FILTER_CRYPTO_AES256_SHA256}]),
]:
    try:
        c = SevenZipCompressor(filters=filters, password="x")
        print(label, "OK", c.methods_map, c.coders)
    except Exception as e:
        print(label, "FAIL", type(e).__name__, e)

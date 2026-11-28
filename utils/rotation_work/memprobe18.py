import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import sys, tracemalloc, gc, lzma
sys.path.insert(0, "/workspace")

# Clean process: cost of LZMA2 compressors with various dict sizes
for label, filt in [
    ("preset7 default", {"id": lzma.FILTER_LZMA2, "preset": 7}),
    ("dict 16MiB explicit", {"id": lzma.FILTER_LZMA2, "dict_size": 1<<24}),
    ("dict 1MiB", {"id": lzma.FILTER_LZMA2, "dict_size": 1<<20}),
    ("dict 64KiB", {"id": lzma.FILTER_LZMA2, "dict_size": 1<<16}),
]:
    gc.collect()
    tracemalloc.start()
    c = lzma.LZMACompressor(format=lzma.FORMAT_RAW, filters=[filt])
    cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print(f"{label:24s} traced peak {peak/1048576:8.2f} MiB")
    del c; gc.collect()

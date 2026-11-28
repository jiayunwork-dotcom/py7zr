import site
site.addsitedir("/home/node/.local/lib/python3.11/site-packages")
import pathlib, sys, io
sys.path.insert(0, "/workspace")
import py7zr
from py7zr.compressor import AESCompressor, AESDecompressor
from py7zr.helpers import calculate_crc32

p = pathlib.Path("/workspace/tests/data/encrypted_2.7z")
arc = py7zr.SevenZipFile(p.open("rb"), password="secret")
ms = arc.header.main_streams
for idx, folder in enumerate(ms.unpackinfo.folders):
    aes_coder = folder.coders[0]
    props = aes_coder["properties"]
    packsize = ms.packinfo.packsizes[idx]
    pos = arc.afterheader + ms.packinfo.packpos + ms.packinfo.packpositions[idx]
    arc.fp.seek(pos)
    dec = AESDecompressor(props, "secret")
    enc = AESCompressor("newsecret")
    plain_pieces = []
    new_pack = io.BytesIO()
    new_crc = 0
    remaining = packsize
    block = 1 << 20
    # streaming: feed packed blocks through AES decrypt -> AES encrypt
    while remaining > 0:
        data = arc.fp.read(min(block, remaining))
        if not data:
            print("truncated at", remaining); break
        remaining -= len(data)
        plain = dec.decompress(data)
        if plain:
            plain_pieces.append(plain)
            out = enc.compress(plain)
            new_pack.write(out)
            new_crc = calculate_crc32(out, new_crc)
    tail = dec.decompress(b"")
    if tail:
        plain_pieces.append(tail)
        out = enc.compress(tail)
        new_pack.write(out)
        new_crc = calculate_crc32(out, new_crc)
    out = enc.flush()
    new_pack.write(out)
    new_crc = calculate_crc32(out, new_crc)
    plain_all = b"".join(plain_pieces)
    print(f"folder {idx}: packsize {packsize} newpack {new_pack.tell()} plain {len(plain_all)} (packsize aligned={packsize//16*16}) pad={len(plain_all)-folder.unpacksizes[0]}")
    print("  new props len", len(enc.encode_filter_properties()), "new crc", hex(new_crc))
    # verify new pack decrypts to same plain
    dec2 = AESDecompressor(enc.encode_filter_properties(), "newsecret")
    check = b""
    nb = new_pack.getvalue()
    for i in range(0, len(nb), block):
        check += dec2.decompress(nb[i:i+block])
    check += dec2.decompress(b"")
    print("  re-decrypt match:", check == plain_all)
    # old password cannot decrypt new stream correctly
    dec3 = AESDecompressor(enc.encode_filter_properties(), "secret")
    bad = b""
    for i in range(0, len(nb), block):
        bad += dec3.decompress(nb[i:i+block])
    bad += dec3.decompress(b"")
    print("  old-pw decrypt differs:", bad != plain_all)
arc.close()

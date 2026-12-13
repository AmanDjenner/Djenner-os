#!/usr/bin/env python3
"""Corupe intenționat o imagine DJFS, pentru testul de integritate (scripts/persist-test.sh).

  djfs-tamper.py flip <imagine> <marcaj>
      schimbă primul octet al fiecărei apariții a marcajului (blocul nu mai corespunde
      sumei lui CRC-32: DJFS trebuie să refuze citirea);
  djfs-tamper.py jurnal <imagine>
      atacatorul „priceput”: modifică primul octet de date al primei înregistrări din
      sistem/jurnal și RECALCULEAZĂ sumele CRC ale blocului și inodului; doar lanțul
      SHA-256 al jurnalului mai poate detecta modificarea.

Formatul: core/store/src/fs.rs (blocuri de 4 KiB, inoduri de 512 o în blocurile 1..32).
"""
import struct
import sys
import zlib

BLOCK = 4096


def flip(path, marker):
    data = bytearray(open(path, "rb").read())
    m = marker.encode()
    n, i = 0, data.find(m)
    while i >= 0:
        data[i] ^= 0x20
        n += 1
        i = data.find(m, i + 1)
    if n == 0:
        sys.exit(f"marcajul {marker!r} nu există în imagine")
    open(path, "wb").write(data)
    print(f"djfs-tamper: {n} apariții ale marcajului modificate")


def journal(path):
    f = open(path, "r+b")
    if f.read(8) != b"DJFS\0v01":
        sys.exit("imaginea nu este DJFS")
    for blk in range(1, 33):
        for k in range(BLOCK // 512):
            off = blk * BLOCK + k * 512
            f.seek(off)
            ino = bytearray(f.read(512))
            if ino[0] != 1:
                continue
            ns = ino[32:64].split(b"\0")[0]
            name = ino[64:128].split(b"\0")[0]
            if (ns, name) != (b"sistem", b"jurnal"):
                continue
            first = struct.unpack_from("<I", ino, 128)[0]
            f.seek(first * BLOCK)
            data = bytearray(f.read(BLOCK))
            if zlib.crc32(data) != struct.unpack_from("<I", ino, 192)[0]:
                sys.exit("CRC-ul blocului nu corespunde înainte de modificare")
            data[56] ^= 0x20  # primul octet de date al înregistrării 1 (antet de 56 o)
            f.seek(first * BLOCK)
            f.write(data)
            struct.pack_into("<I", ino, 192, zlib.crc32(data))
            struct.pack_into("<I", ino, 508, zlib.crc32(bytes(ino[:508])))
            f.seek(off)
            f.write(ino)
            print(f"djfs-tamper: înregistrarea 1 din sistem/jurnal modificată (bloc {first}), CRC-uri recalculate")
            return
    sys.exit("sistem/jurnal nu a fost găsit")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "flip":
        flip(sys.argv[2], sys.argv[3])
    elif len(sys.argv) == 3 and sys.argv[1] == "jurnal":
        journal(sys.argv[2])
    else:
        sys.exit(__doc__)

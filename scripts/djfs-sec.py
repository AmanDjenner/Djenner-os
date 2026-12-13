#!/usr/bin/env python3
"""Verificatorul extern al jurnalului de securitate (ADR-0012, ADR-0016 §5) și atacurile
deliberate folosite de testul de persistență (scripts/persist-test.sh).

  djfs-sec.py verifica <imagine> [jurnal-serial ...]
      citește sistem/securitate din imaginea DJFS, verifică lanțul SHA-256 (independent de
      DJENNER: aceeași regulă, reimplementată aici) și compară copia cu sigiliile
      „SIGILIU pornire=… seq=… hash=…” din jurnalele seriale date. Sigiliul „oprire” al
      fiecărei porniri TREBUIE să se afle pe disc cu exact acel hash (trunchierea și
      înlocuirea întregului fișier sunt detectate doar așa: lanțul nu are cheie).
      Ieșire 0 = valid; 1 = lanț rupt sau sigiliu nepotrivit.
  djfs-sec.py trunchiaza <imagine> <n>
      atacatorul elimină ultimele n înregistrări (micșorează fișierul, recalculează CRC-ul
      inodului): DJFS și lanțul rămân consistente; doar sigiliul de pe serial o arată.
  djfs-sec.py modifica <imagine> <index>
      modifică un octet din textul înregistrării <index> și recalculează CRC-urile blocului
      și inodului: lanțul SHA-256 trebuie să detecteze (la montare, în DJENNER).

Formatul DJFS: core/store/src/fs.rs; înregistrarea: core/abi/src/secev.rs (160 o).
"""
import hashlib
import re
import struct
import sys
import zlib

BLOCK = 4096
REC = 160
DIRECT = 16
BOOT, GAP = 1, 3


def find_inode(f, ns, name):
    f.seek(0)
    if f.read(8) != b"DJFS\0v01":
        sys.exit("imaginea nu este DJFS")
    for blk in range(1, 33):
        for k in range(BLOCK // 512):
            off = blk * BLOCK + k * 512
            f.seek(off)
            ino = bytearray(f.read(512))
            if ino[0] != 1:
                continue
            if (ino[32:64].split(b"\0")[0], ino[64:128].split(b"\0")[0]) == (ns, name):
                return off, ino
    return None, None


def blocks_of(f, ino):
    n = struct.unpack_from("<I", ino, 20)[0]
    v = [struct.unpack_from("<I", ino, 128 + i * 4)[0] for i in range(min(n, DIRECT))]
    if n > DIRECT:
        f.seek(struct.unpack_from("<I", ino, 24)[0] * BLOCK)
        ind = f.read(BLOCK)
        v += [struct.unpack_from("<I", ind, i * 8)[0] for i in range(n - DIRECT)]
    return v


def read_file(f, ns, name):
    _, ino = find_inode(f, ns, name)
    if ino is None:
        return None
    size = struct.unpack_from("<Q", ino, 4)[0]
    out = b""
    for b in blocks_of(f, ino):
        f.seek(b * BLOCK)
        out += f.read(BLOCK)
    return out[:size]


def genesis(boot, prev):
    return hashlib.sha256(b"DJENNER-SEC" + struct.pack("<Q", boot) + prev).digest()


def verify(data, start):
    """Aceeași regulă ca djenner_sec::chain::verify. Întoarce (n, hash-uri pe (pornire, seq))."""
    if len(data) % REC:
        raise ValueError("lungime care nu e multiplu de 160 o (înregistrare tăiată)")
    head, last_seq, boot, pending = None, 0, 0, None
    hashes = {}
    for i in range(len(data) // REC):
        raw = data[i * REC:(i + 1) * REC]
        seq, kind = struct.unpack_from("<Q", raw, 0)[0], struct.unpack_from("<H", raw, 16)[0]
        args = struct.unpack_from("<4Q", raw, 32)
        prev = raw[128:160]
        if kind == BOOT and seq == 1:
            if pending:
                raise ValueError(f"gol nedeclarat {pending}")
            if prev != genesis(args[0], head if head is not None else start):
                raise ValueError(f"legătură ruptă la înregistrarea {i} (pornire)")
            boot = args[0]
        else:
            if head is None:
                raise ValueError(f"înregistrarea {i} nu are predecesor")
            if seq == last_seq + 1:
                if prev != head:
                    raise ValueError(f"legătură ruptă la înregistrarea {i} (seq {seq})")
            elif seq > last_seq + 1:
                # Salturile succesive nedeclarate se unesc; declarația trebuie să le acopere.
                pending = (pending[0] if pending else last_seq + 1, seq - 1)
            else:
                raise ValueError(f"secvență invalidă la înregistrarea {i} (seq {seq})")
            if kind == GAP and pending and args[0] <= pending[0] and args[1] >= pending[1]:
                pending = None
        last_seq = seq
        head = hashlib.sha256(raw).digest()
        hashes[(boot, seq)] = head
    if pending:
        raise ValueError(f"gol nedeclarat {pending}")
    return len(data) // REC, hashes


SEAL = re.compile(r"SIGILIU pornire=(\d+) seq=(\d+) hash=([0-9a-f]{64}) \((.*?)\)")


def cmd_verify(img, logs):
    with open(img, "rb") as f:
        data = read_file(f, b"sistem", b"securitate")
        start = read_file(f, b"sistem", b"securitate.inceput")
    if data is None:
        print("djfs-sec: sistem/securitate lipsește")
        return 1
    try:
        n, hashes = verify(data, start if start and len(start) == 32 else bytes(32))
    except ValueError as e:
        print(f"djfs-sec: LANȚ RUPT: {e}")
        return 1
    print(f"djfs-sec: lanț verificat: {n} înregistrări, {len({b for b, _ in hashes})} porniri")
    bad = 0
    for path in logs:
        final = {}
        for line in open(path, encoding="utf-8", errors="replace"):
            m = SEAL.search(line)
            if not m:
                continue
            boot, seq, h, why = int(m[1]), int(m[2]), bytes.fromhex(m[3]), m[4]
            got = hashes.get((boot, seq))
            if got is not None and got != h:
                print(f"djfs-sec: SIGILIU NEPOTRIVIT: pornirea {boot} seq {seq} ({why})")
                bad += 1
            if why == "oprire":
                final[boot] = (seq, h)
        for boot, (seq, h) in final.items():
            if hashes.get((boot, seq)) != h:
                print(f"djfs-sec: SIGILIUL FINAL al pornirii {boot} (seq {seq}) LIPSEȘTE de pe disc: copie trunchiată sau înlocuită")
                bad += 1
            else:
                print(f"djfs-sec: sigiliul final al pornirii {boot} (seq {seq}) găsit pe disc")
    return 1 if bad else 0


def rewrite(img, fn):
    with open(img, "r+b") as f:
        off, ino = find_inode(f, b"sistem", b"securitate")
        if ino is None:
            sys.exit("sistem/securitate lipsește")
        fn(f, ino)
        struct.pack_into("<I", ino, 508, zlib.crc32(bytes(ino[:508])))
        f.seek(off)
        f.write(ino)


def cmd_truncate(img, n):
    def go(f, ino):
        size = struct.unpack_from("<Q", ino, 4)[0]
        new = max(0, size - n * REC)
        # Blocurile rămân aceleași (CRC-ul acoperă blocul întreg): DJFS nu vede nimic.
        struct.pack_into("<Q", ino, 4, new)
        print(f"djfs-tamper: sistem/securitate trunchiat de la {size} la {new} o")
    rewrite(img, go)


def cmd_modify(img, index):
    def go(f, ino):
        pos = index * REC + 70  # în text
        bi = pos // BLOCK
        if bi >= DIRECT:
            sys.exit("indexul cade într-un bloc indirect (nefolosit de test)")
        blk = struct.unpack_from("<I", ino, 128 + bi * 4)[0]
        f.seek(blk * BLOCK)
        data = bytearray(f.read(BLOCK))
        data[pos % BLOCK] ^= 0x01
        f.seek(blk * BLOCK)
        f.write(data)
        struct.pack_into("<I", ino, 192 + bi * 4, zlib.crc32(data))
        print(f"djfs-tamper: înregistrarea {index} din sistem/securitate modificată, CRC-uri recalculate")
    rewrite(img, go)


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) >= 2 and a[0] == "verifica":
        sys.exit(cmd_verify(a[1], a[2:]))
    elif len(a) == 3 and a[0] == "trunchiaza":
        cmd_truncate(a[1], int(a[2]))
    elif len(a) == 3 and a[0] == "modifica":
        cmd_modify(a[1], int(a[2]))
    else:
        sys.exit(__doc__)

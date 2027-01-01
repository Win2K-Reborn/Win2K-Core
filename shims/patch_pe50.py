import struct, sys

p = sys.argv[1]
with open(p, 'rb') as f:
    b = bytearray(f.read())
pe = struct.unpack_from('<I', b, 0x3C)[0]
opt = pe + 24
struct.pack_into('<HH', b, opt + 40, 5, 0)
struct.pack_into('<HH', b, opt + 48, 5, 0)
struct.pack_into('<I', b, opt + 64, 0)
with open(p, 'wb') as f:
    f.write(b)
print(f"Patched {p} -> OS=5.0 Sub=5.0, size={len(b)} bytes")

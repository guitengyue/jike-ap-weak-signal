"""Generate an AX1800MI 7.1_2022032400 UMAC overlay module from its verified original."""
import argparse
import hashlib
from pathlib import Path
import struct


ORIGINAL = '54171772269e778d3133174dcb6e5d677539e501a1cef2c975ca6a61fbda2319'
TEXT = 0x38
TEXT_END = 0x1483AC
HOOKS = {
    0x5706C: ('0601001a', 'cec4031a'),
    0x5B518: ('0600a0e1', 'a7b303ea'),
}
# Only the non-6 GHz side of the incoming (re)association frame dispatch gets here.
# If vap->iv_assoc_min_rssi_thrshld is still its factory -90, run the original
# OCE handling. An opted-in BSS uses rs->rs_abs_rssi from this very frame.
RX = bytes.fromhex('e82dd5e5 a60052e3 343cfc0a 2c3bfcea')
# Default -90 calls the original OCE check and band filter. For an opted-in
# BSS, invalid/unknown [-128,-127] and [0,127] bypass the RSSI decision.
# The existing signed native comparison rejects strictly below the threshold,
# sends the existing status 34 and performs existing node cleanup. Its final
# pointer argument must be NULL: r0 is explicitly zeroed before entering.
ASSOC = bytes.fromhex('e83dd6e5 a60053e3 0600a001 534cfc0a'
                      ' 972200e3 d22098e1 000052e3 5a4cfcaa'
                      ' 7e0072e3 584cfcba 0000a0e3 944ffcea')


def build(original):
    if hashlib.sha256(original).hexdigest() != ORIGINAL:
        raise ValueError('Unsupported module. The SHA-256 must exactly match the audited AX1800MI build.')
    result = bytearray(original)
    for offset, (before, after) in HOOKS.items():
        start = TEXT + offset
        if result[start:start + 4] != bytes.fromhex(before):
            raise ValueError(f'Unexpected instruction at {offset:#x}')
        result[start:start + 4] = bytes.fromhex(after)
    code = RX + ASSOC
    header = struct.unpack_from('<I', original, 32)[0]
    count = struct.unpack_from('<H', original, 48)[0]
    # ET_REL. Append exactly 64 bytes to .text and retain alignment of all
    # following sections. Every original relocation remains relative to its
    # original section and neither of the replaced words has a relocation.
    insertion = TEXT + TEXT_END
    if len(code) != 64 or struct.unpack_from('<II', original, header + 40 + 16) != (TEXT, TEXT_END):
        raise ValueError('Unexpected ELF section layout')
    for index in range(count):
        row = header + 40 * index
        offset = struct.unpack_from('<I', original, row + 16)[0]
        if offset >= insertion:
            struct.pack_into('<I', result, row + 16, offset + len(code))
    struct.pack_into('<I', result, header + 40 + 20, TEXT_END + len(code))
    struct.pack_into('<I', result, 32, header + len(code))
    result[insertion:insertion] = code
    return bytes(result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    if args.source.resolve() == args.output.resolve():
        parser.error('Use a separate output path to retain your original module.')
    patched = build(args.source.read_bytes())
    args.output.write_bytes(patched)
    print(hashlib.sha256(patched).hexdigest())

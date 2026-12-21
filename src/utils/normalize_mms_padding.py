"""Create a separate TShark-friendly copy of this project's reconstructed PCAP.

Only MMS InformationReport Data.bit-string padding is eligible. Never rewrite
the source file or change offsets, lengths, significant bits or timestamps.
"""
import argparse
import csv
import struct
from collections import Counter
from itertools import groupby
from pathlib import Path

if __package__:
    from .reconstruct_pcap import checksum
else:
    from reconstruct_pcap import checksum


def fields(data, pos, limit):
    """Read the single-octet tags and definite lengths used in these reports."""
    while pos < limit:
        if pos + 2 > limit:
            raise ValueError('truncated BER header')
        tag, length = data[pos:pos+2]
        pos += 2
        if tag & 31 == 31:
            raise ValueError('unsupported long BER tag')
        if length >= 128:
            count = length - 128
            if not count or pos + count > limit:
                raise ValueError('invalid BER length')
            length = int.from_bytes(data[pos:pos+count], 'big')
            pos += count
        end = pos + length
        if end > limit:
            raise ValueError('BER length exceeds parent')
        yield tag, pos, end
        pos = end


def bit_strings(data, start, end):
    for tag, lo, hi in fields(data, start, end):
        if tag in (0xa1, 0xa2):  # Data.array or Data.structure
            yield from bit_strings(data, lo, hi)
        elif tag == 0x84:  # Data.bit-string, not an octet string or arbitrary byte sequence
            if hi == lo or data[lo] > 7 or (data[lo] and hi == lo + 1):
                raise ValueError('invalid BIT STRING padding count')
            if data[lo]:
                yield hi - 1, data[lo]


def report_padding(data):
    if not data or data[0] != 0xa3:
        return []
    # Unconfirmed-PDU -> informationReport -> listOfAccessResult.
    (pdu,) = fields(data, 0, len(data))
    service = next(fields(data, pdu[1], pdu[2]))
    if service[0] != 0xa0:
        return []
    spec, results = fields(data, service[1], service[2])
    if spec[0] not in (0xa0, 0xa1) or results[0] != 0xa0:
        raise ValueError('unexpected InformationReport layout')
    return list(bit_strings(data, results[1], results[2]))


def normalize(src, mapping, output, audit):
    counts = Counter()
    with src.open('rb') as source, mapping.open(newline='') as records, \
            output.open('xb') as target, audit.open('x', newline='') as changes:
        header = source.read(24)
        if header != struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1):
            raise ValueError('expected the reconstructed Ethernet PCAP')
        target.write(header)
        log = csv.writer(changes)
        log.writerow(['packet', 'source_record', 'frame_offset', 'unused_bits', 'before', 'after'])
        groups = groupby(csv.DictReader(records), key=lambda m: int(m['packet']))
        for n, (number, entries) in enumerate(groups, 1):
            stamp = source.read(16)
            sec, us, length, wire = struct.unpack('<IIII', stamp)
            frame = bytearray(source.read(length))
            if n != number or len(frame) != length or length != wire:
                raise ValueError(f'packet mismatch at {n}')
            changed = False
            for row in entries:
                if int(row['epoch_us']) != sec * 1000000 + us:
                    raise ValueError(f'timestamp mismatch at {n}')
                if row['encapsulation'] != 'mms':
                    continue
                off = int(row['raw_offset'])
                end = off + int(row['raw_length'])
                if off < 54 or end > length or frame[14] != 0x45 or frame[46] != 0x50:
                    raise ValueError(f'unexpected frame layout at {n}')
                for index, pad in report_padding(frame[off:end]):
                    pos = off + index
                    old = frame[pos]
                    new = old & (0xff << pad)
                    if new != old:
                        log.writerow([n, row['source_record'], pos, pad, f'{old:02x}', f'{new:02x}'])
                        frame[pos] = new
                        counts[f'0x{old ^ new:02x}'] += 1
                        changed = True
            if changed:
                frame[50:52] = b'\x00\x00'
                pseudo = frame[26:34] + struct.pack('!HH', 6, length - 34)
                struct.pack_into('!H', frame, 50, checksum(pseudo + frame[34:]))
                counts['changed_frames'] += 1
            target.write(stamp)
            target.write(frame)
            counts['packets'] += 1
        if source.read(1):
            raise ValueError('missing packet mappings')
    return counts


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    directory = Path('rawdata/pcap')
    if not directory.is_dir():
        directory = Path('.')
    parser.add_argument('--input', type=Path, default=directory/'mms-reconstructed.pcap')
    parser.add_argument('--map', type=Path, default=directory/'mms-map.csv')
    parser.add_argument('--output', type=Path, default=directory/'mms-tshark.pcap')
    parser.add_argument('--audit', type=Path, default=directory/'mms-padding-changes.csv')
    args = parser.parse_args()
    if args.audit.exists():
        parser.error(f'{args.audit} already exists. Choose another path with --audit.')
    print(dict(normalize(args.input, args.map, args.output, args.audit)))

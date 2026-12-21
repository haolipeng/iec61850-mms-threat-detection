"""Offline reconstruction of the released MMS corpus. No packets are transmitted.

Run from the repository root with Python 3.11+. Requires the original bcc71fb
Git object for the transport metadata that is absent from the current export.
"""
import argparse
import csv
import gzip
import io
import subprocess
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import lru_cache
from itertools import groupby
from pathlib import Path
from struct import pack, unpack

ROOT = Path(__file__).resolve().parents[2]
HISTORY = 'bcc71fbddb0bd263c66a473efd223f2fc1b89fc2'
EPOCH_LOCAL = datetime(1970, 1, 1, 8)  # interpret source text as UTC+8
US = timedelta(microseconds=1)
SESSION = bytes.fromhex('01000100')
CONTEXT = bytes.fromhex('020103')
MASK = 0xffffffff


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    n = sum(unpack('!%dH' % (len(data) // 2), data))
    while n >> 16:
        n = (n & 65535) + (n >> 16)
    return 65535 - n


@dataclass(frozen=True, slots=True)
class Endpoint:
    ip: bytes
    port: int
    mac: bytes
    ttl: int
    window: int


@lru_cache(None)
def endpoint(ip, port, mac, ttl, window):
    return Endpoint(bytes(map(int, ip.split('.'))), int(port),
                    bytes.fromhex(mac.replace(':', '')), int(ttl), int(window))


def ethernet(a, b, seq, ack, flags, payload, number):
    ips = a.ip + b.ip
    tcp = pack('!HHIIBBHHH', a.port, b.port, seq, ack, 80, flags, a.window, 0, 0) + payload
    check = checksum(ips + pack('!HH', 6, len(tcp)) + tcp)
    tcp = tcp[:16] + pack('!H', check) + tcp[18:]
    ip = pack('!BBHHHBBH', 69, 0, 20 + len(tcp), number & 65535, 0, a.ttl, 6, 0) + ips
    return b.mac + a.mac + b'\x08\x00' + ip[:10] + pack('!H', checksum(ip)) + ips + tcp


def ber_size(n):
    if n < 128:
        return bytes([n])
    return bytes([129, n]) if n <= 255 else pack('!BH', 130, n)


def tlv(tag, body):
    return bytes([tag]) + ber_size(len(body)) + body


@dataclass(slots=True)
class Record:
    line: int
    frame: int
    time: str
    stamp: int
    stream: str
    a: Endpoint
    b: Endpoint
    seq: int
    ack: int
    size: int
    data: bytes
    tag: str
    service: str
    classification: str = 'mms'
    group: int = 0
    notes: str = ''
    synthetic_ack: bool = False
    offset: int = 0

    def mark(self, reason):
        self.notes = (self.notes + '|' + reason).strip('|')


def read_records(history, current):
    # Only the tag comes from the current capture. Require alignment before joining.
    old = csv.DictReader(history)
    new = csv.DictReader(current)
    for i, (r, fresh) in enumerate(zip(old, new, strict=True), 1):
        if (int(r['line_number']) != i or r['tcp_flags'] != 'AP'
                or any(r[k] != fresh[k] for k in ('timestamp', 'frame_number', 'direction'))
                or ('raw_mms_hex' in fresh and r['raw_mms_hex'] != fresh['raw_mms_hex'])):
            raise ValueError(f'capture mismatch at record {i}')
        t = r['timestamp']
        a = endpoint(r['src_ip'], r['src_port'], r['src_mac'], r['ipv4_ttl'], r['tcp_window'])
        b = endpoint(r['dst_ip'], r['dst_port'], r['dst_mac'], 64 if a.port != 102 else 128, 8192)
        yield Record(i, int(r['frame_number']), t, (datetime.fromisoformat(t)-EPOCH_LOCAL)//US,
                     r['stream_id'], a, b, int(r['tcp_seq']), int(r['tcp_ack']),
                     int(r['frame_mms_size']), bytes.fromhex(r['raw_mms_hex']),
                     fresh['tag'], fresh['service'])


def classify(rows):
    # A long run of unsolicited reports can lack all reverse traffic even if the
    # same connection carries occasional requests much later in the capture.
    runs = defaultdict(list)
    pending = {}
    previous = {}
    high = {}
    def finish_run(flow):
        block = runs.pop(flow, [])
        if sum(item.size for item in block) > 8192:
            for item in block:
                item.synthetic_ack = True

    for r in rows:
        if r.a.port == 102 and r.service == 'UNCONFIRMED':
            runs[r.stream].append(r)
        else:
            finish_run(r.stream)
        key = (r.stream, r.a.port)
        prev = previous.get(key)
        if prev and r.seq != prev.seq + prev.size:
            r.mark('seq_gap' if r.seq > prev.seq + prev.size else 'seq_overlap')
        if r.seq < high.get(key, 0):
            r.mark('earlier_seq')
        high[key] = max(high.get(key, 0), r.seq + r.size)
        previous[key] = r
        overhead = r.size - len(r.data)
        if overhead == 15 and r.data[:4].startswith(b'\x30\x82'):
            if key in pending:
                pending[key][2].mark('unfinished_transfer')
            pending[key] = (r.line, 4 + int.from_bytes(r.data[2:4], 'big'), r)
            r.classification = 'cotp_first'
        elif key in pending:
            r.classification = 'cotp_continuation'
        elif overhead == 7 and r.data[0] in (13, 14):
            r.classification = 'session'
        elif r.data[0] not in (160, 161, 163):
            raise ValueError(f'unexpected record {r.line}')
        if key in pending:
            start, left, _ = pending[key]
            r.group = start
            left -= r.size - (15 if start == r.line else 7)
            if left == 0:
                r.classification = 'cotp_last'
                del pending[key]
            else:
                pending[key] = (start, left, r)
    for flow in list(runs):
        finish_run(flow)
    for _, _, r in pending.values():
        r.mark('unfinished_transfer')


def wrap(r):
    raw = r.data
    if r.classification == 'mms':
        body = SESSION + tlv(97, tlv(48, CONTEXT + tlv(160, raw)))
    elif r.classification == 'cotp_first':
        body = SESSION + b'\x61' + ber_size(4 + int.from_bytes(raw[2:4], 'big')) + raw
    else:
        body = raw  # session negotiation or continuation already begins at the correct layer
    last = r.classification not in ('cotp_first', 'cotp_continuation')
    size = 7 + len(body)
    if size != r.size:
        if size > r.size or not r.group:
            raise ValueError(f'length mismatch at record {r.line}')
        # Retain the surviving bytes and leave a TCP sequence gap. No invented payload.
        r.mark(f'partial_fragment_{r.size-size}_bytes_unavailable')
    return pack('!HHBBB', 768, size, 2, 240, 128 if last else 0) + body


def packets(rows):
    seen = set()
    confirmed = {}
    for stamp, same_time in groupby(rows, key=lambda r: r.stamp):
        group = list(same_time)
        r = group[0]
        a, b, seq, ack, stream = r.a, r.b, r.seq, r.ack, r.stream
        if stream not in seen:
            seen.add(stream)
            c, s, x, y = (a,b,seq,ack) if b.port == 102 else (b,a,ack,seq)
            yield stamp-3, c, s, x-1, 0, 2, b'', stream, 'synthetic_SYN', ()
            yield stamp-2, s, c, y-1, x, 18, b'', stream, 'synthetic_SYN-ACK', ()
            yield stamp-1, c, s, x, y, 16, b'', stream, 'synthetic_ACK', ()
        body = b''
        for item in group:
            if len(group) > 1:
                if (item.a,item.b,item.seq,item.ack) != (a,b,seq,ack):
                    raise ValueError(f'ambiguous timestamp at {item.line}')
                item.mark('shared_tcp_segment_inferred')
            sub = wrap(item)
            item.offset = 54 + len(body) + len(sub) - len(item.data)
            body += sub
        yield stamp, a, b, seq, ack, 24, body, stream, 'reconstructed', group
        if a.port == 102:
            end = seq + len(body)
            if r.synthetic_ack and end > confirmed.get(stream, 0):
                yield stamp+1, b, a, ack, end, 16, b'', stream, 'synthetic_data_ACK', ()
                confirmed[stream] = end
        else:
            confirmed[stream] = max(confirmed.get(stream, 0), ack)


def save(rows, labels, directory):
    counts = Counter()
    directory.mkdir(parents=True, exist_ok=True)
    with (directory/'mms-reconstructed.pcap').open('wb') as out, \
         (directory/'mms-map.csv').open('w', newline='') as mapping:
        out.write(pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        writer = csv.writer(mapping)
        writer.writerow('packet kind epoch_us stream_id tcp_seq tcp_ack source_record frame_number '
                        'time_utc_plus_8 tag supervised_final_tag scenario_id service encapsulation '
                        'fragment_start_record raw_offset raw_length source_tcp_length notes'.split())
        last = 0
        for n, event in enumerate(packets(rows), 1):
            ts, a, b, x, y, flags, body, flow, kind, records = event
            if ts < last:
                raise ValueError(f'time regression at packet {n}')
            last = ts
            x, y = x & MASK, y & MASK
            pkt = ethernet(a, b, x, y, flags, body, n)
            out.write(pack('<IIII', *divmod(ts, 1000000), len(pkt), len(pkt)) + pkt)
            prefix = [n, kind, ts, flow, x, y]
            counts[kind] += 1
            if not records:
                writer.writerow(prefix + ['']*13)
            for r in records:
                supervised, scenario = labels[r.line]
                writer.writerow(prefix + [r.line, r.frame, r.time, r.tag, supervised, scenario,
                                           r.service, r.classification, r.group or '', r.offset,
                                           len(r.data), r.size, r.notes])
                counts[r.classification] += 1
                counts[r.tag] += 1
    print('packets', n, dict(counts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    blob = subprocess.check_output(['git','show',HISTORY+':data/raw/mms_capture_normalized.csv.gz'], cwd=ROOT)
    with gzip.open(io.BytesIO(blob),'rt',newline='') as history, \
         gzip.open(ROOT/'data/raw/mms_capture_normalized.csv.gz','rt',newline='') as current:
        rows = list(read_records(history, current))
    if len(rows) != 428204:
        raise ValueError('incomplete data')
    with (ROOT/'data/labels/mms_full_capture_supervised_labels.csv').open(newline='') as f:
        labels = {int(r['line_number']):(r['final_tag'],r['scenario_id']) for r in csv.DictReader(f)}
    classify(rows)
    save(rows, labels, args.output)


if __name__ == '__main__':
    main()

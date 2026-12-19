#!/usr/bin/env python3
"""Generate synthetic Ethernet/IPv4/UDP packets; standard library only."""
import ipaddress
from pathlib import Path
import struct

BASE = 1700000000


def checksum(data):
    data += b'\0' * (len(data) % 2)
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (~total) & 65535


def packet(port, match=True):
    src = ipaddress.ip_address('198.51.100.1' if match else '198.51.100.2').packed
    dst = ipaddress.ip_address('192.0.2.1').packed
    payload = b'RF2257' if match else b'CLOCK!'
    udp = struct.pack('!HHHH', port, 9000, 8 + len(payload), 0) + payload
    value = checksum(src + dst + struct.pack('!BBH', 0, 17, len(udp)) + udp) or 65535
    udp = udp[:6] + struct.pack('!H', value) + udp[8:]
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(udp), port, 0, 64, 17, 0, src, dst)
    ip = ip[:10] + struct.pack('!H', checksum(ip)) + ip[12:]
    return bytes.fromhex('0200000000020200000000010800') + ip + udp


def pcap(records):
    result = struct.pack('<IHHIIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
    for second, usec, data in records:
        result += struct.pack('<IIII', second, usec, len(data), len(data)) + data
    return result


def generate(directory):
    activation = [(BASE, i * 10000, packet(41001 + i)) for i in range(12)]
    clock = [(BASE + 20, 0, packet(42001, False))]
    probe = [(BASE + 21, 0, packet(41013))]
    for name, records in [('activate', activation), ('clock', clock), ('probe', probe),
                          ('input', activation + clock + probe)]:
        (directory / (name + '.pcap')).write_bytes(pcap(records))


if __name__ == '__main__':
    generate(Path(__file__).resolve().parent)

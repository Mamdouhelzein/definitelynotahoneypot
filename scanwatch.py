"""Detects port scans, including the SYN scans that honeypot.py cannot see.

A SYN scan knocks on a port and leaves before the connection completes, so
ordinary programs never notice. This one reads the raw packets instead.

Run:   sudo python3 scanwatch.py      (Linux only, IPv4 only)

It only listens. It never sends a packet.
"""
import argparse
import socket
import struct
import sys
import time

from honeypot import log, setup_log

WINDOW = 10         # seconds of history to look at
MIN_PORTS = 15      # different ports from one address that count as a scan
COOLDOWN = 60       # seconds before reporting the same address again
MAX_TRACKED = 10_000    # entries kept in memory

SYN, RST, ACK = 0x02, 0x04, 0x10


def parse(packet):
    """Return (source IP, source port, target port, flags), or None."""
    if len(packet) < 20:
        return None
    start = (packet[0] & 0x0F) * 4
    if len(packet) < start + 14:
        return None
    source_port, port = struct.unpack("!HH", packet[start:start + 4])
    return socket.inet_ntoa(packet[12:16]), source_port, port, packet[start + 13]


class Detector:
    """Decides which packets add up to a scan."""

    def __init__(self):
        self.knocks = {}        # ip -> {port: time of last SYN}
        self.half_open = {}     # (ip, source port, port) -> time of SYN
        self.reported = {}      # (event, ip) -> time of last report

    def feed(self, now, ip, source_port, port, flags):
        """Take one packet and return a list of (event, details)."""
        key = (ip, source_port, port)
        if flags & (SYN | ACK) == SYN:
            self.forget_old(now)
            ports = self.knocks.setdefault(ip, {})
            ports[port] = now
            self.half_open[key] = now
            recent = [p for p, seen in ports.items() if now - seen <= WINDOW]
            if len(recent) >= MIN_PORTS and self.is_new("port_scan", ip, now):
                return [("port_scan", {"ports_seen": len(recent), "examples": sorted(recent)[:10]})]
        elif flags & RST:
            # SYN, then a reset with no ACK in between: a SYN scan found an open port
            if self.half_open.pop(key, None) is not None and self.is_new("syn_scan", ip, now):
                return [("syn_scan", {"open_port": port})]
        elif flags & ACK:
            self.half_open.pop(key, None)   # a normal connection
        return []

    def is_new(self, event, ip, now):
        last = self.reported.get((event, ip))
        if last is not None and now - last < COOLDOWN:
            return False
        self.reported[event, ip] = now
        return True

    def forget_old(self, now):
        """Keep memory use bounded, even during a flood of fake addresses."""
        if len(self.half_open) < MAX_TRACKED and len(self.knocks) < MAX_TRACKED:
            return
        self.half_open = {k: t for k, t in self.half_open.items() if now - t <= WINDOW}
        self.knocks = {ip: p for ip, p in self.knocks.items() if now - max(p.values()) <= WINDOW}
        self.reported = {k: t for k, t in self.reported.items() if now - t <= COOLDOWN}
        if len(self.half_open) >= MAX_TRACKED or len(self.knocks) >= MAX_TRACKED:
            self.half_open.clear()
            self.knocks.clear()


def main():
    parser = argparse.ArgumentParser(description="Detect port scans against this machine")
    parser.add_argument("--log", default="scans.jsonl")
    args = parser.parse_args()
    try:
        sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except PermissionError:
        sys.exit("Reading raw packets needs root: sudo python3 scanwatch.py")
    setup_log(args.log)
    print(f"Watching for port scans, logging to {args.log}", flush=True)

    detector = Detector()
    while True:
        packet = parse(sniffer.recv(65535))
        if packet:
            for event, details in detector.feed(time.monotonic(), *packet):
                log(event, packet[0], packet[1], **details)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped.")

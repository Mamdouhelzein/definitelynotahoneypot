"""A simple Telnet honeypot: it looks like a Linux login and never lets anyone in.

It logs the usernames and passwords people try, and labels scanners separately.
Nothing a visitor types is ever executed.

Run:   python3 honeypot.py                  (only this machine can connect)
       python3 honeypot.py --host 0.0.0.0   (other machines can connect)

It cannot see SYN scans, because those never complete a connection.
scanwatch.py does that job.
"""
import argparse
import asyncio
import json
import logging
import os
import random
import re
from collections import Counter
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler

MAX_TRIES = 5           # login attempts per connection
MAX_LINE = 1024         # longest line accepted, in bytes
MAX_CONNECTIONS = 100   # connections handled at the same time
MAX_PER_IP = 10         # connections from one address at the same time
LINE_TIMEOUT = 60       # seconds to wait for each line
HANDSHAKE_WAIT = 8      # seconds to wait for a client that does not speak Telnet
FAIL_DELAY = (1.8, 3.0)  # a real Linux login took 2.0 to 2.6 s to say "incorrect"

# Telnet control bytes (RFC 854)
IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
TERMINAL_TYPE = 24
# What a classic Linux telnetd sends first. It then waits for the client.
OPENING = bytes([IAC, DO, 24, IAC, DO, 32, IAC, DO, 35, IAC, DO, 39])
OPENING_OPTIONS = {24, 32, 35, 39}
ASK_TERMINAL = bytes([IAC, SB, TERMINAL_TYPE, 1, IAC, SE])
# Second round. "WILL 1" means "I will echo", which hides the password.
SECOND_ROUND = bytes([IAC, WILL, 3, IAC, DO, 1, IAC, DO, 31, IAC, WILL, 5,
                      IAC, DO, 33, IAC, WILL, 1])

REQUEST = re.compile(r"^(GET|HEAD|POST|PUT|OPTIONS|CONNECT|DESCRIBE) \S+ (HTTP|RTSP|SIP)/", re.I)

logger = logging.getLogger("honeypot")
active = Counter()      # open connections per IP address


def setup_log(path):
    """Log to the screen and to a file that rotates, so it can't fill the disk."""
    os.umask(0o077)     # logs can hold real passwords: owner-only access
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.addHandler(logging.StreamHandler())
    logger.addHandler(RotatingFileHandler(path, maxBytes=10_000_000, backupCount=9,
                                          encoding="utf-8"))


def log(event, ip, port, **details):
    """Write one event as one line of JSON."""
    # json.dumps escapes control characters, so input can't forge log lines
    logger.info(json.dumps({
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event": event, "ip": ip, "port": port, **details,
    }))


def probe_kind(line):
    """Say which kind of scanner probe a username really is, or None for a person."""
    if line.startswith(b"\x16\x03"):
        return "tls"
    text = line.decode("utf-8", errors="replace")
    request = REQUEST.match(text)
    if request:
        return request.group(2).lower()
    if "\ufffd" in text or not text.isprintable():
        return "binary"
    return None


class Left(Exception):
    """The visitor disconnected. Holds whatever they had typed so far."""


class Telnet:
    """Separates what a visitor types from Telnet control codes."""

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.text = bytearray()     # typed, but not used yet
        self.code = bytearray()     # a control code that is still arriving
        self.answered = set()       # options the client has replied to
        self.agreed = set()         # options the client accepted
        self.terminal = None
        self.after_cr = False

    async def fill(self):
        """Read once from the network and sort the bytes."""
        data = await self.reader.read(512)
        if not data:
            raise Left
        for byte in data:
            if self.code:
                self.code.append(byte)
                self.finish_code()
            elif byte == IAC:
                self.code.append(byte)
            else:
                self.text.append(byte)

    def finish_code(self):
        """Act on a control code once all of it has arrived."""
        code = self.code
        if code[1] == IAC:                      # escaped 255: a real character
            self.text.append(IAC)
        elif code[1] in (WILL, WONT, DO, DONT):
            if len(code) < 3:
                return
            if code[1] in (WILL, WONT):
                self.answered.add(code[2])
                if code[1] == WILL:
                    self.agreed.add(code[2])
        elif code[1] == SB:
            if code[-2:] != bytes([IAC, SE]) and len(code) < 256:
                return
            if code[2:4] == bytes([TERMINAL_TYPE, 0]):
                self.terminal = code[4:-2].decode("ascii", errors="replace")[:40]
        self.code = bytearray()

    async def send(self, data):
        self.writer.write(data)
        await self.writer.drain()

    async def wait_until(self, done, seconds):
        """Keep reading until done() is true or time runs out."""
        async def loop():
            while not done():
                await self.fill()
        try:
            await asyncio.wait_for(loop(), seconds)
        except asyncio.TimeoutError:
            pass

    async def handshake(self):
        """Negotiate the way a Linux telnetd does."""
        await self.send(OPENING)
        await self.wait_until(
            lambda: self.text or OPENING_OPTIONS <= self.answered, HANDSHAKE_WAIT)
        if TERMINAL_TYPE in self.agreed:
            await self.send(ASK_TERMINAL)
            await self.wait_until(lambda: self.text or self.terminal is not None, 2)
        if self.answered:
            await self.send(SECOND_ROUND)

    async def read_line(self, echo):
        """Return one typed line. Raises Left(partial line) if they disconnect."""
        line = bytearray()
        while True:
            while self.text:
                byte = self.text.pop(0)
                if self.after_cr and byte in b"\n\x00":   # second half of Enter
                    self.after_cr = False
                    continue
                self.after_cr = byte == 13
                if byte in b"\r\n":
                    if self.answered:
                        await self.send(b"\r\n")
                    return bytes(line)
                if byte in b"\x08\x7f":                   # backspace
                    if line:
                        line.pop()
                        if echo and self.answered:
                            self.writer.write(b"\b \b")
                    continue
                line.append(byte)
                if len(line) > MAX_LINE:
                    raise ValueError("line too long")
                if echo and self.answered:
                    self.writer.write(bytes([byte]))
            try:
                await self.fill()
            except (Left, ConnectionError):
                raise Left(bytes(line)) from None


def readable(line):
    return line.decode("utf-8", errors="replace")


async def login_screen(telnet, banner, hostname, record):
    """Show the fake login until the visitor leaves or runs out of tries."""
    await telnet.handshake()
    await telnet.send(f"{banner}\r\n".encode())
    is_probe = False

    async def ask(prompt, echo):
        await telnet.send(prompt)
        return await asyncio.wait_for(telnet.read_line(echo), LINE_TIMEOUT)

    for _ in range(MAX_TRIES):
        try:
            username = await ask(f"{hostname} login: ".encode(), echo=True)
        except Left as left:
            username = left.args[0] if left.args else b""
            if username and not is_probe:
                kind = probe_kind(username)
                if kind:
                    record("probe", kind=kind, data=readable(username))
                else:
                    record("login", username=readable(username), password=None)
            raise
        if not username:
            continue            # a real login just asks again

        kind = probe_kind(username)
        if kind and not is_probe:
            is_probe = True     # later lines belong to the same probe
            record("probe", kind=kind, data=readable(username))
        password = None
        try:
            password = readable(await ask(b"Password: ", echo=False))
        except Left as left:
            password = readable(left.args[0]) if left.args and left.args[0] else None
            raise
        finally:
            if not is_probe:
                record("login", username=readable(username), password=password)
        await asyncio.sleep(random.uniform(*FAIL_DELAY))
        await telnet.send(b"\r\nLogin incorrect\r\n")


async def handle(reader, writer, banner, hostname):
    """Deal with one visitor."""
    ip, port = writer.get_extra_info("peername")[:2]

    def record(event, **details):
        log(event, ip, port, **details)

    if active.total() >= MAX_CONNECTIONS or active[ip] >= MAX_PER_IP:
        record("rejected")
        writer.close()
        return

    active[ip] += 1
    record("connect")
    telnet = Telnet(reader, writer)
    reason = "finished"
    try:
        await login_screen(telnet, banner, hostname, record)
    except (Left, ConnectionError):
        reason = "left"
    except asyncio.TimeoutError:
        reason = "timeout"
    except ValueError:
        reason = "line too long"
    finally:
        active[ip] -= 1
        if not active[ip]:
            del active[ip]
        record("disconnect", reason=reason, telnet=bool(telnet.answered),
               terminal=telnet.terminal)
        writer.close()


async def main():
    parser = argparse.ArgumentParser(description="A simple Telnet honeypot")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2323)
    parser.add_argument("--banner", default="Ubuntu 22.04.4 LTS",
                        help="system name to show; match the machine's other services")
    parser.add_argument("--hostname", default="ubuntu", help='name shown before "login:"')
    parser.add_argument("--log", default="honeypot.jsonl")
    args = parser.parse_args()
    setup_log(args.log)

    server = await asyncio.start_server(
        lambda r, w: handle(r, w, args.banner, args.hostname), args.host, args.port)
    print(f"Honeypot listening on {args.host}:{args.port}, logging to {args.log}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nStopped.")

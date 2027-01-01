"""A very simple honeypot: a fake Telnet login that never lets anyone in.

It logs the visitors it serves and the usernames/passwords they try.
It cannot see SYN scans, because those never complete a connection.
Nothing an attacker types is ever executed.

Run:   python3 honeypot.py                  (only this machine can connect)
       python3 honeypot.py --host 0.0.0.0   (other machines can connect)
"""
import argparse
import asyncio
import json
import re
from datetime import datetime, timezone

LOG_FILE = "honeypot.jsonl"
BANNER = b"Ubuntu 22.04.4 LTS\r\n"
MAX_TRIES = 3          # login attempts per connection
TIMEOUT = 30           # seconds to wait for each line
MAX_LINE = 1024        # longest line accepted, in bytes
MAX_CONNECTIONS = 100  # connections handled at the same time

active = 0


def log(event, ip, port, **details):
    """Write one event as one line of JSON, and show it on screen."""
    entry = {
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event": event, "ip": ip, "port": port, **details,
    }
    # json.dumps escapes control characters, so input can't forge log lines
    line = json.dumps(entry)
    print(line, flush=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


async def ask(reader, writer, prompt):
    """Send a prompt and return the line that comes back (None if they left)."""
    writer.write(prompt)
    await writer.drain()
    data = await asyncio.wait_for(reader.readline(), TIMEOUT)
    if not data:
        return None
    data = re.sub(rb"\xff[\xfb-\xfe].", b"", data, flags=re.S)  # Telnet control codes
    return data.decode("utf-8", errors="replace").strip("\r\n\x00")


async def handle(reader, writer):
    """Deal with one visitor."""
    global active
    ip, port = writer.get_extra_info("peername")[:2]
    if active >= MAX_CONNECTIONS:
        writer.close()
        return

    active += 1
    log("connect", ip, port)
    try:
        writer.write(BANNER)
        for _ in range(MAX_TRIES):
            username = await ask(reader, writer, b"login: ")
            if username is None:
                break
            password = await ask(reader, writer, b"Password: ")
            log("login", ip, port, username=username, password=password)
            if password is None:
                break
            await asyncio.sleep(1)  # real logins pause after a wrong password
            writer.write(b"\r\nLogin incorrect\r\n")
            await writer.drain()
    except (asyncio.TimeoutError, ConnectionError, ValueError) as e:
        # too slow, dropped the connection, or sent an oversized line
        log("error", ip, port, reason=type(e).__name__)
    finally:
        active -= 1
        log("disconnect", ip, port)
        writer.close()


async def main():
    parser = argparse.ArgumentParser(description="A very simple Telnet honeypot")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2323)
    args = parser.parse_args()

    server = await asyncio.start_server(handle, args.host, args.port, limit=MAX_LINE)
    print(f"Honeypot listening on {args.host}:{args.port}, logging to {LOG_FILE}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nStopped.")

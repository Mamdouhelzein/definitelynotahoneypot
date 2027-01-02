import asyncio
import json
import os
import struct
import tempfile
import unittest
from unittest import mock

import honeypot
import report
import scanwatch
from scanwatch import ACK, RST, SYN

REFUSE_ALL = bytes([255, 252, 24, 255, 252, 32, 255, 252, 35, 255, 252, 39])


class HoneypotTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.events = []
        for name, value in (
            ("log", lambda event, ip, port, **d: self.events.append({"event": event, **d})),
            ("FAIL_DELAY", (0, 0)),
            ("HANDSHAKE_WAIT", 0.3),
        ):
            patcher = mock.patch.object(honeypot, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.server = await asyncio.start_server(
            lambda r, w: honeypot.handle(r, w, "TestOS 1.0", "box"), "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.server.close()

    async def send(self, *chunks):
        """Send data, hang up, and return everything the honeypot replied."""
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            for chunk in chunks:
                writer.write(chunk)
                await writer.drain()
                await asyncio.sleep(0.02)
            writer.write_eof()
            reply = await asyncio.wait_for(reader.read(), 10)
        except ConnectionError:
            reply = b""
        finally:
            writer.close()
        for _ in range(100):
            if self.found("disconnect") or self.found("rejected"):
                break
            await asyncio.sleep(0.02)
        return reply

    def found(self, name):
        return [e for e in self.events if e["event"] == name]

    async def test_login_is_logged_and_rejected(self):
        reply = await self.send(b"root\r\nhunter2\r\n")
        self.assertIn(b"TestOS 1.0\r\nbox login: ", reply)
        self.assertIn(b"Login incorrect", reply)
        login = self.found("login")[0]
        self.assertEqual((login["username"], login["password"]), ("root", "hunter2"))

    async def test_opening_bytes_match_linux_telnetd(self):
        # The exact pattern nmap uses to recognise "Linux telnetd"
        reply = await self.send()
        self.assertTrue(reply.startswith(b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27"))

    async def test_username_is_echoed_but_password_is_hidden(self):
        reply = await self.send(REFUSE_ALL, b"root\r\0hunter2\r\0")
        self.assertIn(b"\xff\xfb\x01", reply)   # "I will echo"
        self.assertIn(b"root", reply)
        self.assertNotIn(b"hunter2", reply)

    async def test_control_codes_split_across_packets(self):
        await self.send(*[bytes([b]) for b in REFUSE_ALL + b"pi\r\0raspberry\r\0"])
        login = self.found("login")[0]
        self.assertEqual((login["username"], login["password"]), ("pi", "raspberry"))

    async def test_terminal_type_is_recorded(self):
        accept = bytes([255, 251, 24]) + REFUSE_ALL[3:]
        await self.send(accept, b"\xff\xfa\x18\x00xterm\xff\xf0")
        self.assertEqual(self.found("disconnect")[0]["terminal"], "xterm")

    async def test_backspace_edits_the_line(self):
        await self.send(b"roooo\x7f\x08t\r\npw\r\n")
        self.assertEqual(self.found("login")[0]["username"], "root")

    async def test_stops_after_max_tries(self):
        reply = await self.send(b"a\nb\n" * 20)
        self.assertEqual(reply.count(b"Login incorrect"), honeypot.MAX_TRIES)
        self.assertEqual(len(self.found("login")), honeypot.MAX_TRIES)

    async def test_username_is_kept_when_visitor_leaves_early(self):
        await self.send(b"admin\r\n")
        self.assertEqual(self.found("login"), [{"event": "login", "username": "admin", "password": None}])

    async def test_scanner_probes_are_not_counted_as_logins(self):
        for data, kind in ((b"GET / HTTP/1.0\r\nHost: x\r\n\r\n", "http"),
                           (b"OPTIONS sip:nm SIP/2.0\r\nVia: x\r\n", "sip"),
                           (b"\x16\x03\x01\x00\x05hello\n", "tls"),
                           (b"\x00\x0cbinary\r\n", "binary")):
            with self.subTest(kind=kind):
                self.events.clear()
                await self.send(data)
                self.assertEqual([p["kind"] for p in self.found("probe")], [kind])
                self.assertEqual(self.found("login"), [])

    async def test_oversized_line_is_dropped(self):
        await self.send(b"A" * 5000 + b"\n")
        self.assertEqual(self.found("login"), [])
        self.assertEqual(self.found("disconnect")[0]["reason"], "line too long")

    async def test_endless_control_code_does_not_use_memory(self):
        telnet = honeypot.Telnet(None, None)
        telnet.reader = mock.Mock(read=mock.AsyncMock(return_value=b"\xff\xfa" + b"x" * 510))
        await telnet.fill()
        self.assertLess(len(telnet.code), 256)

    async def test_too_many_connections_are_rejected_and_logged(self):
        with mock.patch.object(honeypot, "MAX_PER_IP", 0):
            await self.send()
        self.assertEqual(len(self.found("rejected")), 1)
        self.assertEqual(honeypot.active.total(), 0)


class LogTest(unittest.TestCase):
    def test_input_cannot_forge_a_log_line(self):
        with self.assertLogs(honeypot.logger, "INFO") as logs:
            honeypot.log("login", "1.2.3.4", 1, username='x"}\n{"event":"fake"}')
        line = logs.records[0].getMessage()
        self.assertNotIn("\n", line)
        self.assertEqual(json.loads(line)["event"], "login")


class DetectorTest(unittest.TestCase):
    def setUp(self):
        self.detector = scanwatch.Detector()

    def test_many_ports_is_a_scan_reported_once(self):
        events = [e for p in range(100) for e in self.detector.feed(0, "1.2.3.4", 5000, p, SYN)]
        self.assertEqual([name for name, _ in events], ["port_scan"])

    def test_slow_knocks_are_not_a_scan(self):
        events = [e for p in range(50) for e in self.detector.feed(p * 5, "1.2.3.4", 5000, p, SYN)]
        self.assertEqual(events, [])

    def test_syn_then_reset_is_a_syn_scan(self):
        self.assertEqual(self.detector.feed(0, "1.2.3.4", 5000, 23, SYN), [])
        self.assertEqual(self.detector.feed(0, "1.2.3.4", 5000, 23, RST), [("syn_scan", {"open_port": 23})])

    def test_normal_connection_is_ignored(self):
        for flags in (SYN, ACK, RST | ACK):
            self.assertEqual(self.detector.feed(0, "1.2.3.4", 5000, 23, flags), [])

    def test_memory_is_bounded(self):
        with mock.patch.object(scanwatch, "MAX_TRACKED", 50):
            for i in range(500):
                self.detector.feed(0, f"10.0.{i // 256}.{i % 256}", 1, 23, SYN)
        self.assertLessEqual(len(self.detector.half_open), 50)

    def test_parse(self):
        ip = bytes([0x45]) + bytes(11) + bytes([1, 2, 3, 4]) + bytes(4)
        tcp = struct.pack("!HH", 5000, 23) + bytes(9) + bytes([SYN]) + bytes(6)
        self.assertEqual(scanwatch.parse(ip + tcp), ("1.2.3.4", 5000, 23, SYN))
        self.assertIsNone(scanwatch.parse(b"short"))


class ReportTest(unittest.TestCase):
    def test_counts_and_skips_damaged_lines(self):
        login = {"time": "2027-01-01T07:00:00+00:00", "event": "login", "ip": "1.2.3.4",
                 "username": "root", "password": "\x1b[31mred"}
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "log.jsonl")
            with open(path, "w", encoding="utf-8") as f:
                f.write(json.dumps(login) + "\nnot json\n[]\n" + json.dumps(login) + "\n")
            text = report.report(report.load([path]))
        self.assertIn("2  login attempts", text)
        self.assertNotIn("\x1b", text)

    def test_empty(self):
        self.assertEqual(report.report([]), "No events yet.")


if __name__ == "__main__":
    unittest.main()

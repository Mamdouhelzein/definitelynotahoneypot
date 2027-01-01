import asyncio
import json
import os
import tempfile
import unittest
from unittest import mock

import honeypot


class HoneypotTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        patcher = mock.patch.object(
            honeypot, "LOG_FILE", os.path.join(self.dir.name, "log.jsonl"))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.server = await asyncio.start_server(
            honeypot.handle, "127.0.0.1", 0, limit=honeypot.MAX_LINE)
        self.port = self.server.sockets[0].getsockname()[1]

    async def asyncTearDown(self):
        self.server.close()

    async def send(self, data):
        """Send data, then return everything the honeypot replied."""
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        writer.write(data)
        writer.write_eof()
        try:
            return await asyncio.wait_for(reader.read(), 10)
        except ConnectionResetError:
            return b""
        finally:
            writer.close()

    def events(self, name):
        with open(honeypot.LOG_FILE, encoding="utf-8") as f:
            return [e for e in map(json.loads, f) if e["event"] == name]

    async def test_login_is_logged_and_rejected(self):
        reply = await self.send(b"root\r\nhunter2\r\n")
        self.assertIn(b"Login incorrect", reply)
        login = self.events("login")[0]
        self.assertEqual((login["username"], login["password"]), ("root", "hunter2"))

    async def test_connection_closes_after_three_tries(self):
        reply = await self.send(b"a\nb\n" * 5)
        self.assertEqual(reply.count(b"Login incorrect"), 3)
        self.assertEqual(len(self.events("login")), 3)

    async def test_input_cannot_break_the_log_format(self):
        await self.send(b'x"}\r{"event":"fake"}\n\x1b[31mred\n')
        self.assertEqual(self.events("fake"), [])
        self.assertEqual(self.events("login")[0]["password"], "\x1b[31mred")

    async def test_oversized_line_is_dropped(self):
        await self.send(b"A" * 5000 + b"\n")
        self.assertEqual(self.events("login"), [])
        self.assertEqual(len(self.events("error")), 1)


if __name__ == "__main__":
    unittest.main()

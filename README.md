# definitelynotahoneypot

It is a honeypot. A very simple one, in Python. It pretends to be a Telnet login, always says
"wrong key", and writes down every key people try.

One file, no dependencies, about 100 lines.

```
$ nc 127.0.0.1 2323
Ubuntu 22.04.4 LTS
login: root
Password: 123456

Login incorrect
```

What gets saved to `honeypot.jsonl`:

```json
{"time": "2027-01-01T07:19:32+00:00", "event": "login", "ip": "127.0.0.1", "port": 45226, "username": "root", "password": "123456"}
```

## Run it

```
python3 honeypot.py                  # only your machine can connect
python3 honeypot.py --host 0.0.0.0   # other machines can connect
python3 -m unittest                  # run the tests
```

## How it works

1. A visitor connects and sees a fake Ubuntu login.
2. They type a username and password. There is no password check, so no guess can succeed.
3. The attempt is saved as one line of JSON.
4. After 3 tries they are disconnected.

Nothing a visitor types is ever executed. Each visitor gets 30 seconds per answer,
lines are capped at about 1 KB, and at most 100 visitors are served at once.

## What an attacker sees

Results from real scans with nmap 7.94SVN:

| Scan | nmap reports | The honeypot logs |
|---|---|---|
| SYN scan, port 2323 | `open 3d-nfsd` (a guess from the port number) | nothing |
| `-sV`, port 2323 | `3d-nfsd?` plus the banner and login prompt | nmap's probes, recorded as odd logins |
| `-sV`, port 23 | `telnet?` | not checked |

## Known limits

- **SYN scans are invisible.** They never complete a connection, so the program never sees them.
- **nmap does not confirm it as Telnet.** The honeypot skips the option negotiation real Telnet servers do.
- **A careful human will spot it.** The password is visible while typing, and every login fails.
- **Scanner probes are logged as logins**, for example the username `GET / HTTP/1.0`.
- Visitors beyond the 100 limit are dropped without a log entry.

## Next steps

- [ ] Telnet negotiation and a hidden password prompt
- [ ] Label scanner probes separately from real login attempts
- [ ] Detect SYN scans at the packet level
- [ ] Log analyzer: top passwords, top IPs, attacks per hour

## Use it safely

Only expose it on an isolated, disposable server that you own, with a provider that
allows honeypots. Never run it exposed on a home, work or university network.
Keep the log private: it holds IP addresses and sometimes real passwords.

## License

MIT

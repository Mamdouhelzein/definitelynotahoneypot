# definitelynotahoneypot

It is a honeypot. It pretends to be a Linux Telnet login, never lets anyone in, and
writes down every key people try. A second tool catches the quiet port scans that the
login itself cannot see.

Pure Python, no dependencies.

![nmap shows "telnet?" before and "Linux telnetd" after](docs/nmap-before-after.png)

*Output from real nmap 7.94SVN scans of an isolated lab machine, redrawn as a picture.
Ports 21, 22 and 80 are genuine services; port 23 is the honeypot.*

## The problem this project solves

The first version printed a banner and a login prompt. It worked, but nmap gave it away:
every real service got a name and version, and mine got a question mark.

To find out why, I compared it with a genuine Telnet server:

| | First version | Genuine Linux Telnet server | Now |
|---|---|---|---|
| First thing sent | The banner | Option negotiation | Option negotiation |
| Password while typing | Visible | Hidden | Hidden |
| Delay after a wrong password | Always 1.0 s | 2.0 to 2.6 s | Random, 1.8 to 3.0 s |
| `nmap -sV` result | `telnet?` | varies by version | `Linux telnetd` |
| Ordinary nmap SYN scan | Not noticed | Not noticed | Caught by `scanwatch.py` |

nmap also ships a rule that recognises Cowrie, a well-known honeypot, from the first
bytes it sends. Small protocol details matter.

## What's inside

| File | Job |
|---|---|
| `honeypot.py` | The fake login. Logs attempts, and labels scanner probes separately. |
| `scanwatch.py` | Reads raw packets to detect port scans, including SYN scans. |
| `report.py` | Summarises the logs: top passwords, IP addresses, activity by hour. |
| `test_honeypot.py` | 21 tests. |

## Try it

Needs Python 3.11 or newer.

```
python3 honeypot.py            # terminal 1: only your machine can connect
telnet 127.0.0.1 2323          # terminal 2: play the attacker
python3 report.py              # see what was captured
```

What the attacker sees:

```
Ubuntu 22.04.4 LTS
ubuntu login: root
Password:

Login incorrect
ubuntu login:
```

What gets logged:

```json
{"time": "2027-01-02T07:12:43+00:00", "event": "login", "ip": "127.0.0.1", "port": 40912, "username": "root", "password": "123456"}
```

Plain `nc` works too, but the prompt takes 8 seconds to appear unless you press Enter,
because the honeypot first waits for a Telnet reply.

Other options:

```
python3 honeypot.py --host 0.0.0.0 --banner "Ubuntu 24.04 LTS" --hostname web01
sudo python3 scanwatch.py      # Linux only
python3 -m unittest            # run the tests
```

Set `--banner` to match the machine's other services. An SSH server from one Ubuntu
version beside a Telnet banner from another is a giveaway.

## How it works

**The login.** On connection it sends the same four negotiation requests a classic Linux
Telnet server sends, then waits. It takes over echoing, so usernames appear and passwords
do not. There is no password check at all, so no guess can succeed.

**The scan watcher.** A SYN scan starts a connection and resets it before it completes, so
the operating system never tells the honeypot. `scanwatch.py` reads the packets instead and
raises two alerts:

- `syn_scan`: a SYN followed by a reset, with no completed connection in between
- `port_scan`: 15 or more different ports tried from one address within 10 seconds

**Why two programs?** Reading raw packets needs root. Keeping it separate means the part
that talks to attackers can run without it.

## Designed to be attacked

- Nothing a visitor types is ever executed.
- Lines, control codes, connections (100 in total, 10 per address) and waiting times are all capped.
- Logs rotate at 10 MB with 9 backups, so they cannot fill the disk.
- Log files are readable only by their owner, and are never committed to Git.
- Input is escaped in the log and in the report, so a hostile "password" cannot forge a log
  entry or send control codes to your terminal.

## Known limits

- **No real-world data yet.** It has only been tested in a lab, not on the internet.
- **It is not undetectable.** Every login fails, and anyone can read this code.
- **It imitates an older Telnet server.** Ubuntu 24.04's own one opens with slightly different bytes.
- **Slow scans get past `port_scan`**, and source addresses in SYN packets can be forged, so an
  alert is a clue and not proof.
- **Harmless resets can trigger `syn_scan`**, for example a client that cancels a connection early.
- `scanwatch.py` supports IPv4 only.

## Use it safely

Only expose it on an isolated, disposable server that you own, with a provider that allows
honeypots. Do not expose it from a home, work or university network. To receive traffic on
port 23 without running the honeypot as root, start it with `--host 0.0.0.0` and forward the
port:

```
sudo iptables -t nat -A PREROUTING -p tcp --dport 23 -j REDIRECT --to-ports 2323
```

Keep the logs private: they hold IP addresses and sometimes real passwords.

## Next steps

- [ ] Run it on a disposable server for a week and publish anonymised results
- [ ] IPv6 support in the scan watcher

## License

MIT

# Multi-threaded Port Scanner

A simple multi-threaded TCP connect port scanner written in Python.

> **For educational and ethical use only.** Scan only hosts you own or have written permission to test.
> For practice, use [scanme.nmap.org](http://scanme.nmap.org/), a host the Nmap project provides for this purpose.

## Features

- Multi-threaded scanning (`ThreadPoolExecutor`)
- Single ports, ranges and lists: `80`, `1-1000`, `22,80,443`, `20-25,80`
- Preset of common ports (`--common`)
- Configurable number of threads and socket timeout
- Service names for well-known ports
- Input validation (port range 1–65535, unknown hosts)
- Saving results to a file
- Unit tests (pytest)

## How it works

The scanner performs a **TCP connect scan**: for each port it tries to complete a full TCP handshake
(`socket.connect_ex`). If the connection succeeds, the port is reported as open.
This is the same technique as `nmap -sT`. It does not need administrator rights, but it is easy to detect:
every attempt is a full connection and appears in the target's logs and firewall/IDS alerts.

## Requirements

- Python 3.8+
- No external dependencies (pytest only for tests)

## Installation

```bash
git clone https://github.com/limpyf/port-scanner.git
cd port-scanner
```

## Usage

```bash
python scanner.py -t <target> (--common | -p PORTS) [--threads N] [--timeout SEC] [-o FILE]
```

| Option | Description |
|---|---|
| `-t, --target` | Target IP address or hostname (required) |
| `-p, --ports` | Ports to scan: `80`, `1-1000`, `22,80,443`, `20-25,80` |
| `--common` | Scan a preset of common ports |
| `--threads` | Number of threads (default: 100) |
| `--timeout` | Socket timeout in seconds (default: 1.0) |
| `-o, --output` | Save results to a file |

### Examples

```bash
python scanner.py -t 127.0.0.1 --common
python scanner.py -t 192.168.1.1 -p 1-1000 --threads 200
python scanner.py -t scanme.nmap.org -p 22,80,443 -o result.txt
```

### Example output

```text
--------------------------------------------------
ETHICAL USE ONLY. SCAN ONLY TARGETS YOU OWN OR MAY TEST.
--------------------------------------------------
Scanning 127.0.0.1 (127.0.0.1) - 12 ports, 100 threads
--------------------------------------------------
Port 8765 is open
Progress: 12/12
--------------------------------------------------
Time taken: 0:00:01.013377
Open ports found: 1

==================================================
SCAN RESULTS
==================================================
Port 8765  | Unknown         | OPEN
==================================================
```

## Running tests

```bash
pip install -r requirements.txt
python -m pytest
```

## Detection (Blue Team view)

A connect scan leaves clear traces:
- many connection attempts from one source IP to many ports in a short time;
- firewall logs with lots of connections that are opened and immediately closed (or refused, RST);
- IDS alerts, e.g. Suricata/Snort port scan rules.

## Limitations

- TCP only (no UDP scanning)
- IPv4 only
- Service names come from a static port list; the scanner does not grab banners

## License

MIT, see [LICENSE](LICENSE).

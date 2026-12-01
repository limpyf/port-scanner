import argparse
import socket
import sys
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List

MIN_PORT = 1
MAX_PORT = 65535

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
    993, 995, 1723, 3306, 3389, 5432, 5900, 8080, 8443,
]

SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "MSRPC", 139: "NetBIOS", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S", 1723: "PPTP",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC",
    8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
}


def get_service_name(port: int) -> str:
    if port in SERVICES:
        return SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp").upper()
    except OSError:
        return "Unknown"


class PortScanner:
    def __init__(self, target: str, timeout: float = 1.0):
        self.target = target
        self.ip = socket.gethostbyname(target)
        self.timeout = timeout
        self.open_ports = []

    def scan_port(self, port: int) -> bool:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                return sock.connect_ex((self.ip, port)) == 0
        except OSError:
            return False

    def scan_range(self, start_port: int, end_port: int, threads: int = 100) -> List[int]:
        self.open_ports = []
        ports_list = list(range(start_port, end_port + 1))
        return self._execute_scan(ports_list, threads)

    def scan_specific_ports(self, ports: List[int], threads: int = 50) -> List[int]:
        self.open_ports = []
        return self._execute_scan(ports, threads)

    def _execute_scan(self, ports, threads: int) -> List[int]:
        total = len(ports)
        print(f"Scanning {self.target} ({self.ip}) - {total} ports, {threads} threads")
        print('-' * 50)

        start_time = datetime.now()
        open_ports = []

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(self.scan_port, port): port for port in ports}
            completed = 0

            for future in as_completed(futures):
                port = futures[future]
                if future.result():
                    open_ports.append(port)
                    print(f"Port {port} is open")

                completed += 1
                if completed % 500 == 0 or completed == total:
                    print(f"Progress: {completed}/{total}")

        end_time = datetime.now()
        duration = end_time - start_time

        self.open_ports = sorted(open_ports)

        print('-' * 50)
        print(f"Time taken: {duration}")
        print(f"Open ports found: {len(self.open_ports)}")
        return self.open_ports

    def scan_common_ports(self, threads: int = 50) -> List[int]:
        print(f"Scanning {self.target} for common ports")
        return self.scan_specific_ports(COMMON_PORTS, threads)

    def get_port_services(self) -> Dict[int, str]:
        return {port: get_service_name(port) for port in self.open_ports}

    def print_result(self):
        if not self.open_ports:
            print("\nNo open ports found.")
            return

        print("\n" + "=" * 50)
        print("SCAN RESULTS")
        print("=" * 50)
        services = self.get_port_services()
        for port in self.open_ports:
            print(f"Port {port:<5d} | {services[port]:<15s} | OPEN")
        print("=" * 50)


def parse_ports(ports_arg: str) -> List[int]:
    ports = set()
    for part in ports_arg.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                start_txt, end_txt = part.split("-", 1)
                start, end = int(start_txt), int(end_txt)
            else:
                start = end = int(part)
        except ValueError:
            raise ValueError(f"Invalid port value: '{part}'")

        if start > end:
            raise ValueError(f"Invalid range '{part}': start port is greater than end port")
        if start < MIN_PORT or end > MAX_PORT:
            raise ValueError(f"Ports must be between {MIN_PORT} and {MAX_PORT}: '{part}'")

        ports.update(range(start, end + 1))

    if not ports:
        raise ValueError("No ports specified")
    return sorted(ports)


def main():
    parser = argparse.ArgumentParser(
        description="Multi-threaded Port Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scanner.py -t 127.0.0.1 --common
  python scanner.py -t 192.168.1.1 -p 1-1000
  python scanner.py -t 10.0.0.5 -p 80,443,8080
        """
    )
    parser.add_argument("-t", "--target", required=True, help="Target IP or Hostname")
    parser.add_argument("-p", "--ports", type=str, help="Ports (e.g., 80, 80-100, 1-1000)")
    parser.add_argument("--common", action="store_true", help="Scan common ports only")
    parser.add_argument("--threads", type=int, default=100, help="Number of threads")
    parser.add_argument("--timeout", type=float, default=1.0, help="Socket timeout")
    parser.add_argument("-o", "--output", help="Save results to file")

    args = parser.parse_args()

    if not args.common and not args.ports:
        print("Error: You must specify either --common or --ports")
        return 1
    if args.threads < 1:
        print("Error: --threads must be at least 1")
        return 1
    if args.timeout <= 0:
        print("Error: --timeout must be greater than 0")
        return 1

    ports = None
    if not args.common:
        try:
            ports = parse_ports(args.ports)
        except ValueError as e:
            print(f"Error: {e}")
            return 1

    print("-" * 50)
    print("ETHICAL USE ONLY. SCAN ONLY TARGETS YOU OWN OR MAY TEST.")
    print("-" * 50)

    try:
        scanner = PortScanner(args.target, timeout=args.timeout)
    except socket.gaierror:
        print(f"Error: cannot resolve host '{args.target}'")
        return 1

    try:
        if args.common:
            scanner.scan_common_ports(args.threads)
        else:
            scanner.scan_specific_ports(ports, args.threads)
        scanner.print_result()
    except KeyboardInterrupt:
        print("\nScan interrupted by user.")
        return 130

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(f"Target: {args.target} ({scanner.ip})\n")
                f.write(f"Date: {datetime.now()}\n")
                f.write(f"Open Ports: {scanner.open_ports}\n")
                for p, s in scanner.get_port_services().items():
                    f.write(f"Port {p}: {s}\n")
        except OSError as e:
            print(f"Error: cannot write '{args.output}': {e}")
            return 1
        print(f"Results saved to {args.output}")

    return 0


if __name__ == "__main__":
    sys.exit(main())

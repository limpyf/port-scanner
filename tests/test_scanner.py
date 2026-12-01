import os
import socket
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner import PortScanner, get_service_name, parse_ports, main  # noqa: E402


class TestParsePorts:
    def test_single_port(self):
        assert parse_ports("80") == [80]

    def test_range(self):
        assert parse_ports("20-23") == [20, 21, 22, 23]

    def test_list_and_ranges_deduplicated_and_sorted(self):
        assert parse_ports("443, 80,79-81") == [79, 80, 81, 443]

    def test_empty_parts_ignored(self):
        assert parse_ports("80,,") == [80]

    @pytest.mark.parametrize("value", ["abc", "80-", "-80", "1-2-3", "8o"])
    def test_invalid_values(self, value):
        with pytest.raises(ValueError):
            parse_ports(value)

    def test_reversed_range(self):
        with pytest.raises(ValueError, match="greater than end"):
            parse_ports("100-10")

    @pytest.mark.parametrize("value", ["0", "65536", "0-10", "65530-70000"])
    def test_out_of_bounds(self, value):
        with pytest.raises(ValueError, match="between"):
            parse_ports(value)

    def test_no_ports(self):
        with pytest.raises(ValueError, match="No ports"):
            parse_ports(" , ")


class TestServiceName:
    def test_known(self):
        assert get_service_name(22) == "SSH"
        assert get_service_name(5432) == "PostgreSQL"

    def test_unknown(self):
        assert get_service_name(65000) == "Unknown"


@pytest.fixture
def listening_port():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.bind(("127.0.0.1", 0))
    server.listen()
    yield server.getsockname()[1]
    server.close()


class TestPortScanner:
    def test_detects_open_port(self, listening_port):
        scanner = PortScanner("127.0.0.1", timeout=0.5)
        assert scanner.scan_specific_ports([listening_port], threads=1) == [listening_port]

    def test_closed_port(self, listening_port):
        scanner = PortScanner("127.0.0.1", timeout=0.5)
        with socket.socket() as tmp:
            tmp.bind(("127.0.0.1", 0))
            closed = tmp.getsockname()[1]
        assert scanner.scan_specific_ports([closed], threads=1) == []

    def test_scan_range(self, listening_port):
        scanner = PortScanner("127.0.0.1", timeout=0.5)
        assert listening_port in scanner.scan_range(listening_port, listening_port, threads=1)


class TestMain:
    def test_requires_mode(self, monkeypatch):
        monkeypatch.setattr(sys, "argv", ["scanner.py", "-t", "127.0.0.1"])
        assert main() == 1

    def test_invalid_ports(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["scanner.py", "-t", "127.0.0.1", "--ports", "99999"])
        assert main() == 1
        assert "between" in capsys.readouterr().out

    def test_scan_and_save(self, monkeypatch, tmp_path, listening_port):
        out = tmp_path / "result.txt"
        monkeypatch.setattr(sys, "argv", [
            "scanner.py", "-t", "127.0.0.1", "--ports", str(listening_port),
            "--timeout", "0.5", "-o", str(out),
        ])
        assert main() == 0
        assert f"Port {listening_port}" in out.read_text(encoding="utf-8")

    def test_unresolvable_host(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["scanner.py", "-t", "no-such-host.invalid", "-p", "80"])
        assert main() == 1
        assert "cannot resolve host" in capsys.readouterr().out

    def test_short_ports_flag(self, monkeypatch, listening_port):
        monkeypatch.setattr(sys, "argv", [
            "scanner.py", "-t", "127.0.0.1", "-p", str(listening_port), "--timeout", "0.5",
        ])
        assert main() == 0

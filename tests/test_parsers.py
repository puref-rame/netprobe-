"""Тесты для netprobe.io.parsers."""
import pytest
from netprobe.io.parsers import parse_target_line
from netprobe.core.dns import DNSTarget
from netprobe.core.http import HTTPTarget
from netprobe.core.https import HTTPSTarget
from netprobe.core.ssh import SSHTarget
from netprobe.core.base import NetworkTarget


def test_parse_target_line_dns_port():
    """Порт 53 -> DNSTarget."""
    target = parse_target_line("8.8.8.8:53")
    assert isinstance(target, DNSTarget)
    assert target.port == 53


@pytest.mark.parametrize("port,expected", [
    (443, HTTPSTarget),
    (22, SSHTarget),
    (53, DNSTarget),
    (80, HTTPTarget),
    (8080, HTTPTarget),
    (3306, NetworkTarget),
])
def test_parse_target_line_routing(port, expected):
    """Параметризованный тест: порт -> ожидаемый класс."""
    target = parse_target_line(f"host.example:{port}")
    assert isinstance(target, expected)


def test_parse_target_line_ipv6():
    """Поддержка IPv6 в формате [::1]:443."""
    target = parse_target_line("[2001:db8::1]:443")
    assert isinstance(target, HTTPSTarget)
    assert target.ip == "2001:db8::1"


def test_parse_target_line_invalid_port():
    """Невалидный порт вызывает ValueError."""
    with pytest.raises(ValueError, match="Port out of range"):
        parse_target_line("example.com:99999")


def test_parse_target_line_empty_line():
    """Пустая строка вызывает ValueError."""
    with pytest.raises(ValueError, match="Empty line"):
        parse_target_line("")


def test_parse_target_line_comment_handling():
    """Строка с комментарием обрабатывается корректно (после strip)."""
    # parse_target_line ожидает уже очищенную строку
    # Проверка, что strip работает как ожидается
    target = parse_target_line("  example.com:443  ")
    assert target.ip == "example.com"
    assert target.port == 443


def test_parse_target_line_dpi_mode_creates_dpitarget():
    """dpi_mode=True создаёт DPITarget независимо от порта."""
    from netprobe.core.dpi import DPITarget
    target = parse_target_line("example.com:443", dpi_mode=True, trusted_ranges=[])
    assert isinstance(target, DPITarget)
    assert target.domain == "example.com"


def test_parse_target_line_invalid_port_message():
    """Невалидный порт выдаёт корректное сообщение об ошибке."""
    with pytest.raises(ValueError, match="Port out of range"):
        parse_target_line("example.com:99999")

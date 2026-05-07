"""Тесты для netprobe.core.base."""
import pytest
from netprobe.core.base import NetworkTarget


def test_is_valid_ipv4():
    """Валидный IPv4-адрес проходит проверку."""
    target = NetworkTarget("1.1.1.1", 53)
    assert target.is_valid() is True
    assert target.ip == "1.1.1.1"
    assert target.port == 53


def test_is_valid_domain():
    """Валидный домен проходит проверку."""
    target = NetworkTarget("example.com", 443)
    assert target.is_valid() is True
    assert target.ip == "example.com"


def test_is_valid_invalid_port():
    """Невалидный порт не проходит проверку."""
    target = NetworkTarget("1.1.1.1", 99999)
    assert target.is_valid() is False


def test_is_valid_negative_port():
    """Отрицательный порт не проходит проверку."""
    target = NetworkTarget("1.1.1.1", -1)
    assert target.is_valid() is False


def test_service_info_initially_empty():
    """service_info инициализируется пустым словарём."""
    target = NetworkTarget("1.1.1.1", 53)
    assert target.service_info == {}

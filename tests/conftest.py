"""Глобальные фикстуры для тестов NetProbe."""
import pytest
import socket
from unittest.mock import AsyncMock, MagicMock, patch


@pytest.fixture
def mock_asyncio_open_connection():
    """Фикстура для мокирования asyncio.open_connection."""
    with patch("asyncio.open_connection") as mock:
        mock_reader = AsyncMock()
        mock_writer = AsyncMock()
        mock.return_value = (mock_reader, mock_writer)
        yield mock, mock_reader, mock_writer


@pytest.fixture
def sample_dns_response_a_record():
    """Валидный DNS-ответ с одной A-записью (RFC 1035)."""
    return bytes.fromhex(
        "abcd8180"
        "00010001"
        "00000000"
        "076578616d706c6503636f6d00"
        "00010001"
        "c00c"
        "00010001"
        "000000e6"
        "0004"
        "5db8d822"
    )

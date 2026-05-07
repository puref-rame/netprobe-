"""Тесты для netprobe.core.http."""
import pytest
import asyncio
from unittest.mock import AsyncMock, patch
from netprobe.core.http import HTTPTarget


@pytest.fixture
def mock_http_connection():
    """Фикстура для мокирования HTTP-соединения."""
    with patch("netprobe.core.http.asyncio.open_connection") as mock:
        mock_reader = AsyncMock()
        mock_writer = AsyncMock()
        # Делаем write и close асинхронными
        mock_writer.write = AsyncMock()
        mock_writer.close = AsyncMock()
        mock_writer.wait_closed = AsyncMock()
        mock.return_value = (mock_reader, mock_writer)
        yield mock, mock_reader, mock_writer


@pytest.mark.asyncio
async def test_parse_success_headers(mock_http_connection):
    """Парсинг успешного HTTP-ответа."""
    mock, mock_reader, mock_writer = mock_http_connection
    
    mock_response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: nginx/1.18.0\r\n"
        b"X-Powered-By: PHP/7.4\r\n"
        b"\r\n"
    )
    mock_reader.readuntil = AsyncMock(return_value=mock_response)
    
    target = HTTPTarget("10.0.0.1", 80)
    result = await target.scan(timeout=1.0)
    
    assert result is True
    assert target.service_info["server"] == "nginx/1.18.0"
    assert target.service_info["x_powered_by"] == "PHP/7.4"


@pytest.mark.asyncio
async def test_scan_timeout(mock_http_connection):
    """Обработка таймаута."""
    mock, _, _ = mock_http_connection
    mock.side_effect = asyncio.TimeoutError()
    
    target = HTTPTarget("10.0.0.1", 80)
    result = await target.scan(timeout=0.001)
    
    assert result is False
    assert target.service_info["status"] == "timeout"

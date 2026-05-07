"""Тесты для netprobe.core.dns."""
import pytest
from netprobe.core.dns import DNSTarget


@pytest.mark.asyncio
async def test_parse_response_valid_a_record(sample_dns_response_a_record):
    """Парсинг валидного DNS-ответа с A-записью."""
    target = DNSTarget("8.8.8.8", 53)
    success, info = target._parse_response(sample_dns_response_a_record)
    
    assert success is True
    assert info["protocol"] == "DNS"
    assert "93.184.216.34" in info["resolved_ips"]
    assert info["type"] == "A"


@pytest.mark.asyncio
async def test_parse_response_truncated_header():
    """Обработка обрезанного заголовка (<12 байт)."""
    target = DNSTarget("8.8.8.8", 53)
    success, info = target._parse_response(b"\xab\xcd\x01\x00")
    
    assert success is False
    assert info["error"] == "too_short"


@pytest.mark.asyncio
async def test_parse_response_dns_error_rcode():
    """Обработка ненулевого RCODE (NXDOMAIN)."""
    response = bytes.fromhex(
        "abcd80030001000000000000"
        "076578616d706c6503636f6d00"
        "00010001"
    )
    target = DNSTarget("8.8.8.8", 53)
    success, info = target._parse_response(response)
    
    assert success is False
    assert info["rcode"] == 3
    assert info["status"] == "dns_error"


@pytest.mark.asyncio
async def test_parse_response_with_compression_pointer(sample_dns_response_a_record):
    """Ответ с pointer-сжатием (0xC0) парсится корректно."""
    # sample_dns_response_a_record уже содержит сжатие: c00c -> pointer to offset 12
    target = DNSTarget("8.8.8.8", 53)
    success, info = target._parse_response(sample_dns_response_a_record)
    
    assert success is True
    assert "93.184.216.34" in info["resolved_ips"]
    assert info["type"] == "A"


@pytest.mark.asyncio
async def test_parse_response_no_a_records():
    """Ответ без A-записей возвращает пустой список, но success=True."""
    # Ответ: заголовок + вопрос, но ANCOUNT=0
    response = bytes.fromhex(
        "abcd8180"      # TXID, flags
        "00010000"      # QDCOUNT=1, ANCOUNT=0
        "00000000"      # NSCOUNT, ARCOUNT
        "076578616d706c6503636f6d00"  # QNAME: example.com
        "00010001"      # QTYPE=A, QCLASS=IN
    )
    target = DNSTarget("8.8.8.8", 53)
    success, info = target._parse_response(response)
    
    assert success is True  # Нет ошибки, просто нет записей
    assert info["resolved_ips"] == []
    assert info["note"] == "Open, no A records"


@pytest.mark.asyncio
async def test_parse_response_multiple_a_records():
    """Ответ с несколькими A-записями парсит все корректно."""
    # Минимальный ответ с двумя A-записями (упрощённый)
    response = bytes.fromhex(
        "abcd8180"
        "00010002"      # ANCOUNT=2
        "00000000"
        "076578616d706c6503636f6d00"
        "00010001"
        "c00c"
        "00010001"
        "000000e6"
        "0004"
        "5db8d822"      # 93.184.216.34
        "c00c"
        "00010001"
        "000000e6"
        "0004"
        "6814179a"      # 104.20.23.154
    )
    target = DNSTarget("8.8.8.8", 53)
    success, info = target._parse_response(response)
    
    assert success is True
    assert "93.184.216.34" in info["resolved_ips"]
    assert "104.20.23.154" in info["resolved_ips"]
    assert len(info["resolved_ips"]) == 2

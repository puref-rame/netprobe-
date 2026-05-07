"""Модуль для парсинга и сериализации целей сканирования."""
import json
import logging
import ipaddress
from pathlib import Path
from typing import Dict, List, Union, Optional

from netprobe.core.http import HTTPTarget
from netprobe.core.base import NetworkTarget
from netprobe.core.https import HTTPSTarget
from netprobe.core.ssh import SSHTarget
from netprobe.core.dns import DNSTarget
from netprobe.core.dpi import DPITarget

logger = logging.getLogger("netprobe")
TargetType = Union[
    NetworkTarget, HTTPSTarget,
    SSHTarget, DNSTarget, DPITarget,
    HTTPTarget
]


def parse_target_line(
    line: str,
    dpi_mode: bool = False,
    trusted_ranges: Optional[List[ipaddress.IPv4Network]] = None,
    skip_tls: bool = False
) -> TargetType:
    """Парсит 'host:port' в цель."""
    line = line.strip()
    if not line:
        raise ValueError("Empty line")

    if line.startswith('['):
        end = line.find(']')
        if end == -1:
            raise ValueError("Invalid IPv6")
        host = line[1:end]
        if end + 1 >= len(line) or line[end + 1] != ':':
            raise ValueError("IPv6: missing port")
        port_str = line[end + 2:]
    else:
        parts = line.rsplit(':', 1)
        if len(parts) != 2:
            raise ValueError("Missing port")
        host, port_str = parts

    try:
        port = int(port_str)
    except ValueError:
        raise ValueError(f"Port not int: {port_str}")
    if not (1 <= port <= 65535):        raise ValueError(f"Port out of range: {port}")

    if dpi_mode:
        return DPITarget(
            host, port,
            trusted_ranges or [],
            skip_tls=skip_tls
        )

    if port == 443:
        return HTTPSTarget(host)
    if port == 22:
        return SSHTarget(host, port)
    if port in (53, 853):
        return DNSTarget(host, port)
    if port in (80, 8080, 8000):
        return HTTPTarget(host, port)
    return NetworkTarget(host, port)
    

def read_targets(
    file_path: str,
    dpi_mode: bool = False,
    trusted_ranges: Optional[List[ipaddress.IPv4Network]] = None,
    skip_tls: bool = False
) -> List[TargetType]:
    """Читает цели из файла."""
    targets = []
    with open(file_path, encoding="utf-8") as f:
        for num, line in enumerate(f, 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                t = parse_target_line(
                    s,
                    dpi_mode=dpi_mode,
                    trusted_ranges=trusted_ranges,
                    skip_tls=skip_tls
                )
                targets.append(t)
            except ValueError as e:
                logger.warning(f"Line {num}: {e} — skip")
            except Exception as e:
                logger.error(f"Line {num}: {type(e).__name__}: {e} — skip")
    if not targets:
        raise ValueError("No valid targets")
    return targets


def serialize_result(target: TargetType, is_open: bool) -> Dict[str, object]:
    """Сериализует результат."""
    r = {
        "ip": target.ip,
        "port": target.port,
        "is_open": is_open,
        "is_https": isinstance(target, HTTPSTarget),
        "is_dpi": isinstance(target, DPITarget)
    }
    if hasattr(target, "service_info") and target.service_info:
        r["service_info"] = target.service_info
    return r


def save_results_to_json(results: List[Dict], output_path: str) -> None:
    """Сохраняет JSON."""
    p = Path(output_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)


def load_trusted_ranges(file_path: str) -> List[ipaddress.IPv4Network]:
    """Загружает CIDR из файла."""
    ranges = []
    with open(file_path, encoding="utf-8") as f:
        for num, line in enumerate(f, 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            try:
                ranges.append(ipaddress.ip_network(s, strict=False))
            except ValueError as e:
                logger.warning(f"Range line {num}: {e} — skip")
    return ranges

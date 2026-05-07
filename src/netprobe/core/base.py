"""Базовый класс сетевой цели."""
import asyncio
import logging
from typing import Dict
from abc import ABC

logger = logging.getLogger("netprobe")


class NetworkTarget(ABC):
    """Абстрактный базовый класс для всех сетевых целей."""
    
    def __init__(self, ip: str, port: int):
        self.ip = ip
        self.port = port
        self.service_info: Dict = {}

    def is_valid(self) -> bool:
        """Базовая валидация цели."""
        if not (1 <= self.port <= 65535):
            return False
        return bool(self.ip and len(self.ip.strip()) > 0)

    async def scan(self, timeout: float = 1.0) -> bool:
        """Базовая TCP-проверка. Переопределяется в наследниках."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.ip, self.port),
                timeout=timeout
            )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            
            # 🔹 ИСПРАВЛЕННАЯ СТРОКА (было: {'type': TCP/Open})
            self.service_info = {"protocol": "TCP", "status": "open"}
            return True
            
        except Exception as e:
            logger.debug(f"TCP scan failed for {self.ip}:{self.port}: {type(e).__name__}: {e}")
            self.service_info = {"protocol": "TCP", "status": "closed/error"}
            return False

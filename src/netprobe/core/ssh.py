"""Цель SSH с асинхронным баннер-граббингом."""
import asyncio
import re
import logging
from netprobe.core.base import NetworkTarget

logger = logging.getLogger("netprobe")

class SSHTarget(NetworkTarget):
    """SSH-цель (порт 22). Считывает протокольный баннер после установки TCP."""
    def __init__(self, ip: str, port: int = 22):
        super().__init__(ip, port)

    async def scan(self, timeout: float = 1.0) -> bool:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.ip, self.port),
                timeout=timeout
            )
            # SSH-серверы обязаны отправить баннер в формате SSH-<major>.<minor>-<softwareversion>
            banner_bytes = await asyncio.wait_for(reader.readuntil(b"\r\n"), timeout=timeout)
            banner = banner_bytes.decode("utf-8", errors="ignore").strip()
            
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

            # Парсинг версии
            match = re.match(r"^(SSH-\d\.\d-.+)$", banner)
            self.service_info = {
                "protocol": "SSH",
                "raw_banner": banner,
                "version": match.group(1) if match else "unknown",
                "status": "success",
            }
            return True
        except asyncio.TimeoutError:
            self.service_info = {"protocol": "SSH", "status": "timeout"}
            return False
        except (asyncio.IncompleteReadError, OSError) as e:
            logger.debug(f"SSH banner read failed for {self.ip}:{self.port}: {e}")
            self.service_info = {"protocol": "SSH", "status": "connection_closed"}
            return False

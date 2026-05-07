"""HTTP-баннер граббинг (порт 80/8080/8000)."""
import asyncio
import re
import logging
from netprobe.core.base import NetworkTarget

logger = logging.getLogger("netprobe")

class HTTPTarget(NetworkTarget):
    """Цель HTTP. Отправляет HEAD-запрос и извлекает метаданные сервера."""
    def __init__(self, ip: str, port: int = 80):
        super().__init__(ip, port)

    async def scan(self, timeout: float = 3.0) -> bool:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.ip, self.port),
                timeout=timeout
            )
            # HTTP/1.0 принудительно закрывает соединение после ответа (RFC 2616 §8.1.2)
            probe = f"HEAD / HTTP/1.0\r\nHost: {self.ip}\r\nUser-Agent: NetProbe/1.0\r\n\r\n"
            writer.write(probe.encode())
            await writer.drain()

            # Читаем заголовки до двойного CRLF
            response = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"),
                timeout=timeout
            )
            headers = response.decode("utf-8", errors="ignore")

            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

            # Парсим релевантные поля
            server_match = re.search(r"(?i)^Server:\s*(.+)$", headers, re.MULTILINE)
            powered_match = re.search(r"(?i)^X-Powered-By:\s*(.+)$", headers, re.MULTILINE)
            status_line = headers.split("\r\n")[0].strip() if headers else "Unknown"

            self.service_info = {
                "protocol": "HTTP",
                "status_line": status_line,
                "server": server_match.group(1).strip() if server_match else None,
                "x_powered_by": powered_match.group(1).strip() if powered_match else None
            }
            return True

        except asyncio.TimeoutError:
            self.service_info = {"protocol": "HTTP", "status": "timeout"}
            return False
        except Exception as e:
            logger.debug(f"HTTP banner failed for {self.ip}:{self.port}: {type(e).__name__}: {e}")
            self.service_info = {"protocol": "HTTP", "status": "error", "detail": str(e)}
            return False

"""Цель HTTPS с асинхронным TLS-рукопожатием."""
import asyncio
import ssl
import ipaddress
import logging
from netprobe.core.base import NetworkTarget

logger = logging.getLogger("netprobe")

class HTTPSTarget(NetworkTarget):
    def __init__(self, ip: str):
        super().__init__(ip, port=443)

    async def scan(self, timeout: float = 1.0) -> bool:
        """Асинхронная TCP-подключение + TLS-рукопожатие."""
        try:
            # 1. Устанавливаем TCP-соединение
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.ip, self.port),
                timeout=timeout
            )
            
            # 2. Настраиваем SSL-контекст для разведки
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            # 3. Определяем SNI (только для доменов, не для IP)
            server_name = self.ip
            try:
                ipaddress.ip_address(self.ip)
                server_name = None
            except ValueError:
                pass

            # 4. Выполняем асинхронное рукопожатие
            loop = asyncio.get_running_loop()
            await asyncio.wait_for(
                loop.start_tls(writer.transport, context, server_hostname=server_name),
                timeout=timeout
            )
            
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return True
        except (asyncio.TimeoutError, ssl.SSLError, OSError) as e:
            # Логирование с типом исключения и полным repr() для отладки
            logger.debug(f"TLS scan failed for {self.ip}: {type(e).__name__}: {repr(e)}")
            return False

"""Асинхронный DNS-резольвер (TCP-first, с отладкой для Android/Termux)."""
import asyncio
import socket
import struct
import logging
import binascii
from netprobe.core.base import NetworkTarget

logger = logging.getLogger("netprobe")

class DNSTarget(NetworkTarget):
    """DNS-цель. Отправляет A-запрос, приоритет TCP, с детальным логированием."""
    def __init__(self, ip: str, port: int = 53, query_domain: str = "example.com"):
        super().__init__(ip, port)
        self.query_domain = query_domain

    async def scan(self, timeout: float = 3.0) -> bool:
        packet = self._build_query(self.query_domain)
        
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug(f"DNS query packet ({len(packet)} bytes): {binascii.hexlify(packet).decode()}")

        # TCP-first: надёжнее на Android
        try:
            response = await self._send_tcp(packet, timeout)
            if logger.isEnabledFor(logging.DEBUG):
                logger.debug(f"TCP response ({len(response)} bytes): {binascii.hexlify(response[:64]).decode()}...")
            success, info = self._parse_response(response)
            if success:
                self.service_info = {**info, "transport": "TCP"}
                return True
            logger.debug(f"TCP parse failed: {info}")
        except Exception as e:
            logger.debug(f"TCP error: {type(e).__name__}: {e}")

        # Fallback на UDP
        try:
            response = await self._send_udp(packet, timeout)
            if logger.isEnabledFor(logging.DEBUG):
                logger.debug(f"UDP response ({len(response)} bytes): {binascii.hexlify(response[:64]).decode()}...")
            success, info = self._parse_response(response)
            if success:
                self.service_info = {**info, "transport": "UDP"}
                return True
            logger.debug(f"UDP parse failed: {info}")
        except Exception as e:
            logger.debug(f"UDP error: {type(e).__name__}: {e}")

        self.service_info = {"protocol": "DNS", "status": "timeout/refused"}
        return False    
    def _build_query(self, domain: str) -> bytes:
        """Формирует стандартный DNS A-запрос через struct."""
        header = struct.pack('!HHHHHH', 0xABCD, 0x0100, 1, 0, 0, 0)
        qname = b''
        for label in domain.split('.'):
            qname += bytes([len(label)]) + label.encode('ascii')
        qname += b'\x00'
        question = qname + struct.pack('!HH', 1, 1)
        return header + question

    async def _send_udp(self, packet: bytes, timeout: float) -> bytes:
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        try:
            await asyncio.wait_for(loop.sock_sendto(packet, (self.ip, self.port)), timeout=timeout)
            data, _ = await asyncio.wait_for(loop.sock_recvfrom(sock, 4096), timeout=timeout)
            return data
        finally:
            sock.close()

    async def _send_tcp(self, packet: bytes, timeout: float) -> bytes:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.ip, self.port), timeout=timeout
        )
        length_prefix = struct.pack('!H', len(packet))
        writer.write(length_prefix + packet)
        await writer.drain()
        len_data = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        resp_len = struct.unpack('!H', len_data)[0]
        if resp_len > 4096:
            raise ValueError(f"Suspicious response length: {resp_len}")
        data = await asyncio.wait_for(reader.readexactly(resp_len), timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return data

    def _skip_name(self, data: bytes, offset: int) -> int:
        original_offset = offset
        jumped = False
        while True:
            length = data[offset]
            if length == 0:
                offset += 1
                break
            elif (length & 0xC0) == 0xC0:
                if not jumped:
                    original_offset = offset + 2
                jumped = True
                offset = struct.unpack('!H', data[offset:offset+2])[0] & 0x3FFF
            else:
                offset += 1 + length
        return original_offset if jumped else offset

    def _parse_response(self, data: bytes) -> tuple[bool, dict]:
        if len(data) < 12:
            return False, {"error": "too_short", "len": len(data)}
        txid, flags, qdcount, ancount, nscount, arcount = struct.unpack('!HHHHHH', data[:12])
        rcode = flags & 0x000F
        if rcode != 0:
            return False, {"rcode": rcode, "status": "dns_error"}
        offset = 12
        for _ in range(qdcount):
            offset = self._skip_name(data, offset)
            offset += 4
        a_records = []
        for _ in range(ancount):
            if offset + 10 > len(data):
                break
            offset = self._skip_name(data, offset)
            rtype, rclass, ttl, rdlen = struct.unpack('!HHIH', data[offset:offset+10])
            offset += 10
            if rtype == 1 and rclass == 1 and rdlen == 4 and offset + 4 <= len(data):
                ip = '.'.join(str(b) for b in data[offset:offset+4])
                a_records.append(ip)
            offset += rdlen
        if a_records:
            return True, {"protocol": "DNS", "resolved_ips": a_records, "type": "A"}
        return True, {"protocol": "DNS", "resolved_ips": [], "note": "Open, no A records"}

"""DPI/Whitelist validation target (Termux-compatible)."""
import asyncio
import socket
import ipaddress
from typing import List, Optional
from netprobe.core.base import NetworkTarget


class DPITarget(NetworkTarget):
    """Target for DPI/whitelist validation via DNS + CIDR (TLS optional)."""

    def __init__(
        self,
        domain: str,
        port: int = 443,
        trusted_ranges: Optional[List[ipaddress.IPv4Network]] = None,
        skip_tls: bool = False
    ):
        super().__init__(domain, port)
        self.domain = domain
        self.trusted_ranges = trusted_ranges or []
        self.skip_tls = skip_tls

    async def scan(self, timeout: float = 10.0) -> bool:
        verdict = {
            "protocol": "DPI_CHECK",
            "domain": self.domain,
            "dns_resolved": False,
            "ips": [],
            "ip_in_whitelist": False,
            "tls_valid": None,  # None = skipped, False = failed, True = OK
            "cert_cn": None,
            "cert_sans": [],
            "status": "unknown",
            "tls_skipped": self.skip_tls
        }

        # ===== STEP 1: DNS =====
        resolved_ips = []
        try:
            loop = asyncio.get_running_loop()
            infos = await asyncio.wait_for(
                loop.getaddrinfo(self.domain, self.port, family=socket.AF_INET),
                timeout=timeout
            )
            resolved_ips = list({info[4][0] for info in infos})
        except Exception:
            try:
                def sync_resolve():
                    return socket.getaddrinfo(                        self.domain, self.port, family=socket.AF_INET
                    )
                loop = asyncio.get_running_loop()
                infos = await asyncio.wait_for(
                    loop.run_in_executor(None, sync_resolve),
                    timeout=timeout
                )
                resolved_ips = list({info[4][0] for info in infos})
            except Exception:
                verdict["status"] = "dns_failed_or_blocked"
                self.service_info = verdict
                return False

        if not resolved_ips:
            verdict["status"] = "dns_failed_or_blocked"
            self.service_info = verdict
            return False

        verdict["ips"] = resolved_ips
        verdict["dns_resolved"] = True

        # ===== STEP 2: CIDR CHECK =====
        for ip_str in resolved_ips:
            try:
                ip = ipaddress.ip_address(ip_str)
                if any(ip in net for net in self.trusted_ranges):
                    verdict["ip_in_whitelist"] = True
                    break
            except ValueError:
                continue

        # ===== STEP 3: TLS (опционально) =====
        if not self.skip_tls:
            try:
                import ssl
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE

                def do_tls():
                    s = socket.create_connection(
                        (resolved_ips[0], self.port),
                        timeout=timeout
                    )
                    ss = context.wrap_socket(
                        s,
                        server_hostname=self.domain
                    )
                    cert = ss.getpeercert()
                    ss.close()
                s.close()
                return cert

                loop = asyncio.get_running_loop()
                cert = await asyncio.wait_for(
                    loop.run_in_executor(None, do_tls),
                    timeout=timeout
                )

                if cert:
                    verdict["tls_valid"] = True
                    subject = cert.get("subject", [])
                    for t in subject:
                        for k, v in t:
                            if k == "commonName":
                                verdict["cert_cn"] = v
                                break
                    sans = cert.get("subjectAltName", [])
                    verdict["cert_sans"] = [
                        v for k, v in sans if k in ("DNS", "URI")
                    ]
                else:
                    verdict["tls_valid"] = False

            except Exception:
                # TLS failed — но это не критично, если skip_tls не установлен
                verdict["tls_valid"] = False
        else:
            verdict["tls_valid"] = None  # явно пропущено

        # ===== STEP 4: VERDICT (адаптирован для TLS-недоступных сред) =====
        dns_ok = verdict["dns_resolved"]
        ip_ok = verdict["ip_in_whitelist"]
        tls_ok = verdict["tls_valid"]
        tls_skipped = verdict["tls_skipped"]
        cn = verdict["cert_cn"] or ""
        sans = verdict["cert_sans"]
        domain = self.domain

        if dns_ok and ip_ok:
            if tls_ok is True:
                # Полная проверка пройдена
                if domain in cn or domain in sans or f"*.{domain}" in sans:
                    verdict["status"] = "whitelisted"
                else:
                    verdict["status"] = "whitelisted_ip_cert_mismatch"
            elif tls_skipped or tls_ok is None:
                # TLS пропущен намеренно — доверяем только DNS + CIDR
                verdict["status"] = "whitelisted_dns_cidr_only"
            else:                # TLS доступен, но не прошёл — подозрение
                verdict["status"] = "dpi_proxy_or_injection_suspected"
        elif dns_ok and not ip_ok:
            verdict["status"] = "external_or_cloud_ip"
        else:
            verdict["status"] = "blocked_or_unreachable"

        self.service_info = verdict
        # Считаем успешными: полный вайтлист ИЛИ DNS+CIDR при пропущенном TLS
        good = ("whitelisted", "whitelisted_ip_cert_mismatch", "whitelisted_dns_cidr_only")
        return verdict["status"] in good

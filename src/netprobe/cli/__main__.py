"""CLI-точка входа с поддержкой asyncio и DPI-режима."""
import argparse
import asyncio
import sys
import ipaddress
from netprobe.core.base import NetworkTarget
from netprobe.core.https import HTTPSTarget
from netprobe.core.dpi import DPITarget
from netprobe.core.manager import TargetList
from netprobe.io.parsers import (
    read_targets,
    serialize_result,
    save_results_to_json,
    load_trusted_ranges
)
from netprobe.config.logging import setup_logger

logger = None  # Глобальный для доступа в экстренных случаях


async def main_async():
    global logger
    parser = argparse.ArgumentParser(
        description="NetProbe: Async Recon & DPI Scanner"
    )
    parser.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"]
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=1.0,
        help="Connection timeout (s)"
    )
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="Disable progress bar (for CI/logging)"
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=50,
        help="Max concurrent connections"
    )

    # DPI-режим
    parser.add_argument(
        "--dpi",
        action="store_true",
        help="Enable DPI/whitelist validation mode"
    )
    parser.add_argument(
        "--trusted-ranges",
        help="Path to file with trusted CIDR ranges"
    )
    parser.add_argument(
            "--skip-tls",
            action="store_true",
            help="Skip TLS certificate validation in DPI mode (for Termux/mobile networks)"
        )
    
    # Одиночная цель
    single_group = parser.add_argument_group("Single target")
    single_group.add_argument("--ip", help="IP address or domain")
    port_group = single_group.add_mutually_exclusive_group()
    port_group.add_argument("--port", type=int, help="TCP port")
    port_group.add_argument("--https", action="store_true", help="Scan HTTPS (TLS)")

    # Файловый ввод/вывод
    parser.add_argument("--input", help="File with targets (host:port)")
    parser.add_argument("--output", help="Save results to JSON")

    args = parser.parse_args()
    logger = setup_logger(args.log_level)

    # Валидация аргументов
    if args.input and (args.ip or args.port or args.https):
        parser.error("Use either --input or --ip/--port/--https")
    if not args.input and not args.ip:
        parser.error("Either --input or --ip required")
    if args.ip and not (args.port or args.https) and not args.dpi:
        parser.error("--ip requires --port, --https, or --dpi")
    if args.dpi and not args.trusted_ranges:
        logger.warning(
            "--dpi enabled but no --trusted-ranges provided; "
            "IP whitelist check will be skipped"
        )

    # Загрузка доверенных диапазонов
    trusted_ranges = []
    if args.trusted_ranges:
        try:
            trusted_ranges = load_trusted_ranges(args.trusted_ranges)
            logger.info(f"Loaded {len(trusted_ranges)} trusted CIDR ranges")
        except OSError as e:
            logger.error(f"Failed to load trusted ranges: {e}")
            sys.exit(1)

    results = []

    # Обработка одиночной цели
    if args.ip:
        if args.dpi:
            if args.dpi:
                        logger.debug(f"[DPI MODE] Creating DPITarget for {args.ip}")
                        target = DPITarget(
                            args.ip,
                            args.port or 443,
                            trusted_ranges,
                            skip_tls=args.skip_tls  # 🔹 Передаём флаг
                        )
        elif args.https:
            target = HTTPSTarget(args.ip)
        else:
            target = NetworkTarget(args.ip, args.port)

        if not target.is_valid():
            logger.error("Invalid IP or port")
            sys.exit(1)

        is_open = await target.scan(timeout=args.timeout)
        results.append(serialize_result(target, is_open))

    # Обработка файла целей
    else:
        try:
            # КЛЮЧЕВОЕ ИСПРАВЛЕНИЕ: явная передача dpi_mode и trusted_ranges
            targets = read_targets(
                args.input,
                dpi_mode=args.dpi,
                trusted_ranges=trusted_ranges,
                skip_tls=args.skip_tls,
            )
        except (OSError, ValueError) as e:
            logger.error(f"Failed to read input file: {e}")
            sys.exit(1)

        # Фильтрация валидных целей
        valid_targets = []
        for t in targets:
            if not t.is_valid():
                logger.warning(f"Skipping invalid target: {t.ip}:{t.port}")
            else:
                valid_targets.append(t)

        if valid_targets:
            manager = TargetList(valid_targets)
            scan_results = await manager.scan_all(
                timeout=args.timeout,
                concurrency=args.concurrency,
                show_progress=not args.no_progress
            )
            for target, is_open in scan_results.items():
                results.append(serialize_result(target, is_open))

    # Вывод результатов
    if args.output:
        try:
            save_results_to_json(results, args.output)
            logger.info(f"Results saved to {args.output}")
        except OSError as e:
            logger.error(f"Failed to write output: {e}")
            sys.exit(1)
    else:
        for r in results:
            if r.get("is_dpi"):
                status = r.get("service_info", {}).get("status", "unknown")
                logger.info(f"DPI check {r['ip']}: {status}")
            else:
                open_status = "open" if r["is_open"] else "closed"
                ip_display = f"[{r['ip']}]" if ":" in str(r["ip"]) else str(r["ip"])
                prefix = "HTTPS target" if r["is_https"] else "Target"
                logger.info(f"{prefix} {ip_display}:{r['port']} is {open_status}")


def main():
    asyncio.run(main_async())


if __name__ == "__main__":
    main()

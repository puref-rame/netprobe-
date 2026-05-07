"""Менеджер пакетного сканирования с контролем параллелизма."""
import asyncio
from typing import List, Dict
from netprobe.core.base import NetworkTarget

class TargetList:
    """Пакетная обработка целей через asyncio.Semaphore."""

    def __init__(self, targets: List[NetworkTarget]):
        self.targets = targets

    async def scan_all(
        self,
        timeout: float = 1.0,
        concurrency: int = 50,
        show_progress: bool = True
    ) -> Dict[NetworkTarget, bool]:
        semaphore = asyncio.Semaphore(concurrency)

        async def scan_with_limit(target: NetworkTarget) -> bool:
            async with semaphore:
                return await target.scan(timeout)

        tasks = [scan_with_limit(t) for t in self.targets]

        if show_progress and len(self.targets) > 1:
            try:
                from tqdm.asyncio import tqdm
                results = await tqdm.gather(
                    *tasks,
                    desc="Scanning",
                    unit="target",
                    leave=True
                )
            except ImportError:
                results = await asyncio.gather(*tasks)
        else:
            results = await asyncio.gather(*tasks)

        return dict(zip(self.targets, results))

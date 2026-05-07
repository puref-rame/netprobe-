import logging
import sys

def setup_logger(level: str = "INFO") -> logging.Logger:
    """Идемпотентная настройка логгера для CLI и тестов."""
    logger = logging.getLogger("netprobe")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))

    if logger.handlers:
        logger.handlers.clear()

    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))
    logger.addHandler(handler)
    return logger

"""Independent security checks. Network orchestration belongs to the engine."""

from .headers import check_web001, check_web002
from .cookies import check_web003, check_web004
from .access_control import check_web005, check_web006
from .caching import check_web007
from .diagnostics import check_web008

__all__ = [f"check_web{i:03d}" for i in range(1, 9)]

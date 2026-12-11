"""Periodic sync and index run.

One supervised loop: every ``SYNC_INTERVAL_SEC`` it forces a sync (ignoring debounce and
backoff) and brings the index to the new HEAD. An exception in one round is logged by class
only and never ends the loop; cancellation (shutdown) does.
"""

from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .vault import VaultService

logger = logging.getLogger("brain_mcp.scheduler")


async def run_scheduler(vault: VaultService) -> None:
    while True:
        await asyncio.sleep(vault.config.sync_interval_s)
        try:
            await vault.scheduled_round()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            vault.scheduler_errors += 1
            logger.warning("scheduler round failed: %s", type(exc).__name__)

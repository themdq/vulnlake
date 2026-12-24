"""One polite GET with retries."""

import logging
import time
from http.client import HTTPException
from urllib.error import HTTPError
from urllib.request import Request, urlopen

logger = logging.getLogger(__name__)

_MISSING = {403, 404}  # the EPSS site answers 403 for a file that does not exist


def get(url: str, *, attempts: int = 4, first_wait: float = 1.0) -> bytes | None:
    """The body, or None if the file does not exist. Waits twice as long before each retry."""
    for attempt in range(1, attempts + 1):
        try:
            with urlopen(Request(url, headers={"User-Agent": "vulnlake"}), timeout=60) as response:
                body: bytes = response.read()
                return body
        except (OSError, HTTPException) as error:
            if isinstance(error, HTTPError):
                error.close()
                if error.code in _MISSING:
                    return None
                if error.code < 500 and error.code != 429:
                    raise
            if attempt == attempts:
                raise
            logger.warning("%s: %s, retrying", url, error)
            time.sleep(first_wait * 2 ** (attempt - 1))
    raise ValueError("attempts must be at least 1")

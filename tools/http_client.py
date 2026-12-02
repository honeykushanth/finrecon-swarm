# tools/http_client.py
import threading
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

DEFAULT_HEADERS = {"User-Agent": "FinRecon-Swarm/2.0 (Academic-Passive-OSINT)"}
_THREAD_LOCAL = threading.local()


def get_http_session() -> requests.Session:
    """
    Returns a thread-local requests.Session configured with passive headers
    and exponential backoff retries for transient 429/5xx HTTP errors.
    """
    session = getattr(_THREAD_LOCAL, "session", None)
    if session is None:
        session = requests.Session()
        session.headers.update(DEFAULT_HEADERS)
        retry = Retry(
            total=3,
            backoff_factor=0.6,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset(["GET", "HEAD"]),
            respect_retry_after_header=True,
        )
        adapter = HTTPAdapter(max_retries=retry, pool_connections=16, pool_maxsize=16)
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        _THREAD_LOCAL.session = session
    return session

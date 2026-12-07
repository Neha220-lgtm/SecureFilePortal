from urllib.parse import urlparse, urljoin
from flask import request


def is_safe_url(target):
    """
    Validates that a redirect URL is safe (relative URL or matches request host).
    Prevents open-redirect attacks.
    """
    if not target:
        return False
    ref_url = urlparse(request.host_url)
    test_url = urlparse(urljoin(request.host_url, target))
    return (
        test_url.scheme in ("http", "https")
        and ref_url.netloc == test_url.netloc
    )

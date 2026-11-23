"""
Shared helpers used by every module: the common result format,
the HTTP user agent and a small thread-pool wrapper.
"""

import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

import console

# Browser-like user agent: some phishing kits hide the page from obvious bots
# (cloaking), so a generic browser string gives more realistic results.
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0 Safari/537.36"
)

_print_lock = threading.Lock()

# Retry policy: a request that gets NO answer (timeout, network error,
# overloaded server) is repeated before concluding that the target does
# not exist or does not respond. A real negative answer (DNS NXDOMAIN,
# HTTP 404, connection refused) is an answer and is not repeated.
RETRIES = 3              # extra attempts after the first (main.py --retries)
RETRY_DELAY = 1.5        # seconds before the 1st retry, doubled every time
RETRY_STATUS = {429, 500, 502, 503, 504}   # "busy, try again" HTTP codes


def with_retries(func, retries=None, delay=None, retry_on=(Exception,),
                 should_retry=None):
    """
    Call func() and repeat it while it gets no answer: on the exceptions
    listed in retry_on, or while should_retry(result) is True. Waits
    delay, 2*delay, 4*delay... seconds between attempts (exponential
    backoff, so an overloaded server has time to recover).

    Args:
        func (callable): function without arguments doing one attempt.
        retries (int | None): extra attempts (default RETRIES).
        delay (float | None): first wait in seconds (default RETRY_DELAY).
        retry_on (tuple): exception classes meaning "no answer".
        should_retry (callable | None): result -> bool, True to try again.

    Returns:
        object: the result of the last attempt (even if should_retry is
        still True: the caller decides what an unsatisfying answer means).

    Raises:
        Exception: the exception of the last attempt, if all of them failed.
    """
    retries = RETRIES if retries is None else retries
    delay = RETRY_DELAY if delay is None else delay
    for attempt in range(retries + 1):
        last = attempt == retries
        try:
            result = func()
        except retry_on:
            if last:
                raise
        else:
            if last or not (should_retry and should_retry(result)):
                return result
        time.sleep(delay * (2 ** attempt))
    return None  # not reached


def http_get(url, retries=None, **kwargs):
    """
    requests.get() with the project user agent and the retry policy:
    network errors, timeouts and "busy" status codes (429, 5xx) are
    retried; any other status code is a real answer and is returned.

    Args:
        url (str): URL.
        retries (int | None): extra attempts (default RETRIES).
        **kwargs: passed to requests.get() (timeout, params, verify...).

    Returns:
        requests.Response: the last response.

    Raises:
        requests.RequestException: if no attempt got an answer.
    """
    kwargs.setdefault("headers", {"User-Agent": USER_AGENT})
    kwargs["headers"].setdefault("User-Agent", USER_AGENT)
    return with_retries(lambda: requests.get(url, **kwargs), retries=retries,
                        retry_on=(requests.RequestException,),
                        should_retry=lambda r: r.status_code in RETRY_STATUS)


def new_result(module):
    """
    Create an empty result dictionary in the common format shared by all
    check modules.

    Args:
        module (str): name of the module producing the result.

    Returns:
        dict: {"module": str, "data": {}, "signals": [], "errors": []}
    """
    return {"module": module, "data": {}, "signals": [], "errors": []}


def add_signal(result, signal_id, reason):
    """
    Append a signal (a suspicious or relevant fact) to a result dictionary.
    Modules never assign points: weights live only in scoring.py.

    Args:
        result (dict): result dictionary created by new_result().
        signal_id (str): identifier used by scoring.WEIGHTS.
        reason (str): human readable explanation shown in the report.

    Returns:
        None: the result dictionary is modified in place.
    """
    result["signals"].append({"id": signal_id, "reason": reason})


def log(message):
    """
    Print a progress message in a thread-safe way (several threads may
    print at the same time).

    Args:
        message (str): text to print.

    Returns:
        None
    """
    with _print_lock:
        print(message, file=sys.stderr, flush=True)


def run_parallel(func, items, workers, label=None):
    """
    Run func(item) for every item using a pool of threads and collect the
    results. An exception in one item does not stop the others.

    Args:
        func (callable): function taking one item.
        items (iterable): items to process.
        workers (int): maximum number of parallel threads.
        label (str | None): if given, progress is printed with this label.

    Returns:
        dict: {item: return value of func, or the raised Exception}
    """
    items = list(items)
    results = {}
    if not items:
        return results
    done = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(func, item): item for item in items}
        for future in as_completed(futures):
            item = futures[future]
            try:
                results[item] = future.result()
            except Exception as exc:  # keep going if a single item fails
                results[item] = exc
            done += 1
            if label:
                console.progress(label, done, len(items))
    return results

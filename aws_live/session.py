"""
Utilities for reusing boto3 sessions and wrapping API calls with retries.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterator
from functools import lru_cache
from typing import Any, TypeVar

import boto3
import botocore
from botocore.config import Config
from dotenv import load_dotenv
from tenacity import (
    RetryError,
    retry,
    retry_if_exception,
    stop_after_attempt,
    wait_random_exponential,
)

load_dotenv()

T = TypeVar("T")

DEFAULT_REGION = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
AWS_PROFILE = os.getenv("AWS_PROFILE")
BASE_CLIENT_CONFIG = Config(retries={"max_attempts": 10, "mode": "standard"})


@lru_cache(maxsize=1)
def get_boto3_session() -> boto3.session.Session:
    """
    Create a boto3 session once and reuse it.
    """
    session_kwargs: dict[str, Any] = {"region_name": DEFAULT_REGION}
    if AWS_PROFILE:
        session_kwargs["profile_name"] = AWS_PROFILE
    return boto3.session.Session(**session_kwargs)


@lru_cache(maxsize=32)
def get_client(
    service_name: str, region_name: str | None = None
) -> botocore.client.BaseClient:
    """
    Create and cache a boto3 client for the requested service and region.
    """
    session = get_boto3_session()
    return session.client(
        service_name,
        region_name=region_name or DEFAULT_REGION,
        config=BASE_CLIENT_CONFIG,
    )


def _is_retryable(error: Exception) -> bool:
    if isinstance(
        error,
        (
            botocore.exceptions.EndpointConnectionError,
            botocore.exceptions.ConnectTimeoutError,
            botocore.exceptions.ReadTimeoutError,
        ),
    ):
        return True
    if isinstance(error, botocore.exceptions.ClientError):
        code = error.response.get("Error", {}).get("Code")
        return code in {
            "Throttling",
            "ThrottlingException",
            "RequestLimitExceeded",
            "TooManyRequestsException",
            "LimitExceededException",
        }
    return False


def call_with_retries(func: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """
    Invoke a boto3 call with sensible retry defaults.
    """

    @retry(
        reraise=True,
        stop=stop_after_attempt(5),
        wait=wait_random_exponential(multiplier=0.4, max=10),
        retry=retry_if_exception(_is_retryable),
    )
    def _wrapped() -> T:
        return func(*args, **kwargs)

    try:
        return _wrapped()
    except RetryError as exc:  # pragma: no cover - defensive guard
        last_exception = exc.last_attempt.exception()
        if last_exception is not None:
            raise last_exception from exc
        raise


def paginate(
    client: botocore.client.BaseClient,
    method_name: str,
    result_key: str,
    **kwargs: Any,
) -> Iterator[Any]:
    """
    Yield items from a paginated AWS API call while handling empty pages gracefully.
    """
    paginator = client.get_paginator(method_name)
    for page in paginator.paginate(**kwargs):
        yield from page.get(result_key, [])

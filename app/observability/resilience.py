"""Resilience primitives: CircuitBreaker and jittered exponential backoff retries."""

from __future__ import annotations

import logging
import random
import threading
import time
from collections.abc import Callable
from typing import TypeVar

from app.observability.metrics import METRICS

logger = logging.getLogger("sentinelci.resilience")

T = TypeVar("T")


class CircuitBreakerOpenError(RuntimeError):
    """Raised immediately when a dependency's circuit breaker is open."""


class CircuitBreaker:
    """Thread-safe three-state circuit breaker (closed -> open -> half_open -> closed)."""

    def __init__(
        self,
        service_name: str,
        failure_threshold: int = 5,
        recovery_timeout_seconds: float = 30.0,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.service_name = service_name
        self.failure_threshold = max(1, failure_threshold)
        self.recovery_timeout_seconds = max(0.01, recovery_timeout_seconds)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._state = "closed"
        self._failure_count = 0
        self._opened_at: float | None = None
        METRICS.set_circuit_breaker_state(self.service_name, self._state)

    @property
    def state(self) -> str:
        with self._lock:
            self._maybe_transition_to_half_open()
            return self._state

    def _maybe_transition_to_half_open(self) -> None:
        if (
            self._state == "open"
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self.recovery_timeout_seconds
        ):
            self._state = "half_open"
            METRICS.set_circuit_breaker_state(self.service_name, self._state)

    def before_call(self) -> None:
        with self._lock:
            self._maybe_transition_to_half_open()
            if self._state == "open":
                raise CircuitBreakerOpenError(
                    f"Circuit breaker for '{self.service_name}' is open; failing fast."
                )

    def record_success(self) -> None:
        with self._lock:
            self._failure_count = 0
            self._opened_at = None
            if self._state != "closed":
                self._state = "closed"
                METRICS.set_circuit_breaker_state(self.service_name, self._state)

    def record_failure(self) -> None:
        with self._lock:
            self._failure_count += 1
            if self._state == "half_open" or self._failure_count >= self.failure_threshold:
                self._state = "open"
                self._opened_at = self._clock()
                METRICS.set_circuit_breaker_state(self.service_name, self._state)
                logger.warning(
                    "Circuit breaker opened for service '%s' after %d failure(s)",
                    self.service_name,
                    self._failure_count,
                )

    def call(self, fn: Callable[[], T]) -> T:
        self.before_call()
        try:
            result = fn()
        except Exception:
            self.record_failure()
            raise
        self.record_success()
        return result


def retry_with_backoff(
    fn: Callable[[], T],
    *,
    service_name: str,
    max_attempts: int = 3,
    base_delay_seconds: float = 0.25,
    max_delay_seconds: float = 5.0,
    is_retryable: Callable[[Exception], bool] | None = None,
    breaker: CircuitBreaker | None = None,
    sleep_fn: Callable[[float], None] = time.sleep,
) -> T:
    """Execute fn with optional circuit breaker and jittered exponential backoff."""
    attempts = max(1, max_attempts)
    last_exc: Exception | None = None

    for attempt in range(1, attempts + 1):
        if breaker is not None:
            breaker.before_call()
        try:
            result = fn()
            if breaker is not None:
                breaker.record_success()
            return result
        except Exception as exc:
            last_exc = exc
            retryable = is_retryable(exc) if is_retryable is not None else True
            if retryable and breaker is not None:
                breaker.record_failure()
            if not retryable or attempt == attempts:
                raise
            METRICS.record_outbound_retry(service_name)
            exp_delay = min(max_delay_seconds, base_delay_seconds * (2 ** (attempt - 1)))
            jitter = random.uniform(0.0, exp_delay * 0.25)
            sleep_fn(exp_delay + jitter)

    assert last_exc is not None
    raise last_exc

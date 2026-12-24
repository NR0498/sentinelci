class InvalidStateTransitionError(ValueError):
    """Raised when a run, job, or step attempts a disallowed state transition."""


TERMINAL_RUN_STATES = frozenset({"passed", "failed", "cancelled", "timed_out"})
TERMINAL_JOB_STATES = frozenset(
    {"passed", "failed", "cancelled", "skipped", "timed_out"}
)
TERMINAL_STEP_STATES = frozenset({"passed", "failed", "cancelled", "skipped"})

RUN_TRANSITIONS: dict[str, frozenset[str]] = {
    "queued": frozenset(
        {"running", "awaiting_approval", "cancelled", "failed", "timed_out"}
    ),
    "running": frozenset(
        {"awaiting_approval", "passed", "failed", "cancelled", "timed_out"}
    ),
    "awaiting_approval": frozenset({"queued", "running", "cancelled", "failed"}),
    "passed": frozenset(),
    "failed": frozenset(),
    "cancelled": frozenset(),
    "timed_out": frozenset(),
}

JOB_TRANSITIONS: dict[str, frozenset[str]] = {
    "pending": frozenset({"queued", "awaiting_approval", "skipped", "cancelled"}),
    "awaiting_approval": frozenset({"queued", "cancelled", "skipped", "failed"}),
    "queued": frozenset({"running", "cancelled", "skipped", "failed"}),
    "running": frozenset({"passed", "failed", "cancelled", "timed_out"}),
    "passed": frozenset(),
    "failed": frozenset(),
    "cancelled": frozenset(),
    "skipped": frozenset(),
    "timed_out": frozenset(),
}

STEP_TRANSITIONS: dict[str, frozenset[str]] = {
    "queued": frozenset({"running", "skipped", "cancelled", "failed"}),
    "running": frozenset({"passed", "failed", "cancelled"}),
    "passed": frozenset(),
    "failed": frozenset(),
    "cancelled": frozenset(),
    "skipped": frozenset(),
}


def validate_transition(
    entity: str,
    current_status: str,
    target_status: str,
    table: dict[str, frozenset[str]],
) -> None:
    if current_status == target_status:
        return
    allowed = table.get(current_status, frozenset())
    if target_status not in allowed:
        raise InvalidStateTransitionError(
            f"Invalid {entity} transition: '{current_status}' -> '{target_status}'."
        )


def assert_run_transition(current_status: str, target_status: str) -> None:
    validate_transition("run", current_status, target_status, RUN_TRANSITIONS)


def assert_job_transition(current_status: str, target_status: str) -> None:
    validate_transition("job", current_status, target_status, JOB_TRANSITIONS)


def assert_step_transition(current_status: str, target_status: str) -> None:
    validate_transition("step", current_status, target_status, STEP_TRANSITIONS)

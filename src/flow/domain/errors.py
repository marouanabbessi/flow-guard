"""Domain errors — pure, no I/O."""


class FlowError(Exception):
    """Base class for flow-guard errors."""


class InvalidIssueKey(FlowError):
    """The supplied issue key does not match the configured pattern."""


class InvalidMachine(FlowError):
    """The machine definition is invalid."""


class IllegalTransition(FlowError):
    """The requested action is not legal from the current state."""


class UnknownAction(IllegalTransition):
    """No transition exists for the action from the current state."""


class ActorNotAllowed(IllegalTransition):
    """The transition exists but the actor may not perform it."""


class GuardFailed(IllegalTransition):
    """The transition exists but a required guard/evidence check failed."""


class MissingCapability(FlowError):
    """The selected backend does not support a required capability."""

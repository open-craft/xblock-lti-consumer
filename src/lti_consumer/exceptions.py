"""
Exceptions for the LTI Consumer.
"""

from enum import Enum


class LtiError(Exception):
    """
    General error class for LTI Consumer usage.
    """


class ReusableConfigurationUnavailable(LtiError):
    """Legacy block fields and the retained passport table must not stand in for a missing
    registration.
    """


class ExternalConfigurationNotFound(Exception):
    """
    This exception is used  when a reusable external configuration
    is not found for a given external ID.
    """


class ResolutionReason(str, Enum):
    """Adapters turn these into wording, so the stored values are a public contract."""

    UNBOUND = 'unbound'
    MALFORMED = 'malformed'
    NONEXISTENT = 'nonexistent'
    INACTIVE = 'inactive'
    INCOMPLETE = 'incomplete'
    INELIGIBLE = 'ineligible'
    UNSUPPORTED_VERSION = 'unsupported_version'
    MISSING_PUBLISHED_BLOCK = 'missing_published_block'
    MISSING_SERVICE_ROW = 'missing_service_row'


class PlacementResolutionError(LtiError):
    """Callers need a stable failure reason without exposing configuration values."""

    def __init__(self, reason, message, usage_key=None):
        self.reason = reason
        self.usage_key = usage_key
        super().__init__(str(message))


class UnboundSelection(PlacementResolutionError):
    """Nothing is selected, and legacy block fields are not a substitute."""

    def __init__(self, usage_key=None):
        super().__init__(
            ResolutionReason.UNBOUND,
            'This placement has no reusable configuration selected.',
            usage_key,
        )


class UnresolvedRegistration(PlacementResolutionError):
    """A broken selection must not be reported as a missing one."""

    REASONS = frozenset({
        ResolutionReason.MALFORMED,
        ResolutionReason.NONEXISTENT,
        ResolutionReason.INACTIVE,
        ResolutionReason.INCOMPLETE,
        ResolutionReason.INELIGIBLE,
    })
    MESSAGES = {
        ResolutionReason.MALFORMED: 'The selected reusable configuration reference is not a configuration ID.',
        ResolutionReason.NONEXISTENT: 'The selected reusable configuration does not exist.',
        ResolutionReason.INACTIVE: 'The selected reusable configuration is inactive.',
        ResolutionReason.INCOMPLETE: 'The selected reusable configuration is incomplete.',
        ResolutionReason.INELIGIBLE: 'The selected reusable configuration is not available in this course.',
    }

    def __init__(self, reason, usage_key=None):
        if reason not in self.REASONS:
            raise ValueError(f'{reason!r} is not a registration reason')
        super().__init__(reason, self.MESSAGES[reason], usage_key)


class UnsupportedVersion(PlacementResolutionError):
    """No version is guessed from another source."""

    def __init__(self, message='The selected reusable configuration has no usable LTI version.', usage_key=None):
        super().__init__(ResolutionReason.UNSUPPORTED_VERSION, message, usage_key)


class MissingPublishedBlock(PlacementResolutionError):
    """Draft settings may not be safe to expose to learners."""

    def __init__(self, usage_key):
        super().__init__(
            ResolutionReason.MISSING_PUBLISHED_BLOCK,
            'This placement has no published version.',
            usage_key,
        )


class MissingServiceRow(PlacementResolutionError):
    """A missing service row does not mean the author selected the wrong registration."""

    def __init__(self, message='The published placement has no service row.', usage_key=None):
        super().__init__(ResolutionReason.MISSING_SERVICE_ROW, message, usage_key)


class ReusableConfigurationError(Exception):
    """Framework-independent failure for reusable configuration operations.

    Category is one of invalid, conflict, forbidden or not_found. Field is an
    optional dotted member address, for example context.key or lti_1p3.oidc_url.
    Message wording is not contract; adapters translate the category and field
    address into HTTP responses.
    """

    def __init__(self, category, messages, field=None):
        if isinstance(messages, (list, tuple)):
            messages = list(messages)
        else:
            messages = [messages]
        self.category = category
        self.field = field
        self.messages = [str(message) for message in messages]
        super().__init__(*self.messages)

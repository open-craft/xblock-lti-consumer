"""
Exceptions for the LTI Consumer.
"""

from enum import Enum


class LtiError(Exception):
    """
    General error class for LTI Consumer usage.
    """


class ReusableConfigurationUnavailable(LtiError):
    """A placement has no usable reusable configuration.

    No bound registration, unassigned version, or incomplete identity: nothing can serve
    a launch or a token. The retained passport table does not fill in.
    """


class ExternalConfigurationNotFound(Exception):
    """
    This exception is used  when a reusable external configuration
    is not found for a given external ID.
    """


class ResolutionReason(str, Enum):
    """Machine-readable reason a placement cannot be resolved.

    Adapters translate it into wording. The value is public contract, not free text.
    """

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
    """A placement cannot be resolved: a stable reason plus a non-sensitive message.

    reason is a ResolutionReason member. message is diagnostic only and carries no
    credential, key or stored value. usage_key names the placement asked about, or None
    when the caller passed the block itself.
    """

    def __init__(self, reason, message, usage_key=None):
        self.reason = reason
        self.usage_key = usage_key
        super().__init__(str(message))


class UnboundSelection(PlacementResolutionError):
    """No reusable configuration is selected. The legacy fields do not fill in."""

    def __init__(self, usage_key=None):
        super().__init__(
            ResolutionReason.UNBOUND,
            'This placement has no reusable configuration selected.',
            usage_key,
        )


class UnresolvedRegistration(PlacementResolutionError):
    """The selected registration cannot serve this placement.

    REASONS keeps the five cases apart: malformed, nonexistent, inactive, incomplete,
    ineligible. None of them is reported as an unbound placement.
    """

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
    """The selected registration has no usable LTI version. No version is inferred."""

    def __init__(self, message='The selected reusable configuration has no usable LTI version.', usage_key=None):
        super().__init__(ResolutionReason.UNSUPPORTED_VERSION, message, usage_key)


class MissingPublishedBlock(PlacementResolutionError):
    """A placement-addressed read found no published version of the block.

    Callers get nothing back; the draft branch is not read instead.
    """

    def __init__(self, usage_key):
        super().__init__(
            ResolutionReason.MISSING_PUBLISHED_BLOCK,
            'This placement has no published version.',
            usage_key,
        )


class MissingServiceRow(PlacementResolutionError):
    """A valid published binding lacks its placement service row (runtime switch, B1c).

    Kept separate so a provisioning failure is not reported as unbound or as a
    registration problem. The resolver itself never raises it.
    """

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

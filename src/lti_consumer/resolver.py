"""Resolve one placement's effective settings from the registration it selects.

Callers hand in the block from the branch they are serving: the published branch for
learners and service callbacks, the draft branch for Studio preview. They receive the
registration-owned version, the registration itself as the identity source, and the
allowlisted settings it supplies with the placement's explicit overrides applied on top.
Nothing here writes: no row, field, binding or index entry is created, repaired or updated.

Registration authority: the selected registration supplies the version, the identity and
the default of every Appendix A allowlisted field, and a placement overrides only those
fields, by key presence in its placement_overrides settings dictionary. The block's own
lti_version, the legacy lti_1p3_passport_id and external_config fields, the retained
passport table and the derived LtiConfiguration.reusable_configuration foreign key are
never read. External-mode placements keep their own mode and are passed through as
external, without a selection or a registration read.

Binding validation lives in one helper (_binding) that both public entry points call: the
canonical selection read, the registration lookup, the active check and the destination
coverage check each exist once. Launch-only checks stay separate: an unusable version and
an incomplete registration are launch failures rather than binding states, so they do not
tell an author to reselect a perfectly selectable registration. A destination with no
recognized course has no recognized coverage and is ineligible rather than exempt; no
library-specific rule is added by this module.

The allowlist mirrors docs/decisions/0009-reusable-configuration-placement-allowlist.rst
row for row, and a unit test parses that document to prove it. Both Launch URL rows are
allowlisted: each is a connection setting whose default the registration owns and whose
value an explicit placement override may replace (the LTI 1.1 row exists so a legacy
per-block launch URL has somewhere to become an explicit override). Every other
connection, identity and service setting is configuration-only.

The module never promotes a draft: resolve_published loads the published branch and
fails with a typed error when the block has none. A location with no published course
branch at all (a library block, another unsupported key or a missing location) is that
same typed denial: no library block and no draft branch is read in its place.
"""

import uuid
from dataclasses import dataclass
from enum import Enum
from typing import NamedTuple

from lti_consumer.exceptions import (
    MissingPublishedBlock,
    MissingServiceRow,
    PlacementResolutionError,
    ResolutionReason,
    UnboundSelection,
    UnresolvedRegistration,
    UnsupportedVersion,
)
from lti_consumer.exceptions import ReusableConfigurationUnavailable
from lti_consumer.models import ReusableLtiConfiguration
from lti_consumer.plugin import compat
from lti_consumer.reusable_context import covers_course

__all__ = [
    'PLACEMENT_OVERRIDE_ALLOWLIST',
    'BindingState',
    'BindingStatus',
    'MissingPublishedBlock',
    'MissingServiceRow',
    'PlacementOverrideField',
    'PlacementResolutionError',
    'PublishedBinding',
    'ResolutionReason',
    'ResolvedPlacement',
    'UnboundSelection',
    'UnresolvedRegistration',
    'UnsupportedVersion',
    'binding_status',
    'load_published_block',
    'resolve',
    'resolve_published',
    'resolve_published_binding',
]

EXTERNAL_CONFIG_TYPE = 'external'
SUPPORTED_VERSIONS = (ReusableLtiConfiguration.LTI_1P1, ReusableLtiConfiguration.LTI_1P3)

LAUNCH_URL_FIELDS = {
    ReusableLtiConfiguration.LTI_1P1: 'launch_url',
    ReusableLtiConfiguration.LTI_1P3: 'lti_1p3_launch_url',
}


class BindingState(str, Enum):
    """The four selection states a placement can be in.

    ok means the selection names an existing, active registration that covers the
    destination. unbound means no selection. stale means the selection cannot resolve at
    all (malformed, deleted or inactive), so the author may reselect. ineligible means the
    registration exists and is active but its Creation Context does not cover the
    destination, and it is reported separately from unbound.
    """

    OK = 'ok'
    UNBOUND = 'unbound'
    STALE = 'stale'
    INELIGIBLE = 'ineligible'


@dataclass(frozen=True)
class BindingStatus:
    """One placement's binding state plus the reason it is not ok.

    status is never stale for a missing version or missing registration material: those
    are launch facts reported by resolve, not selection problems. reason is None exactly
    when status is ok, and otherwise the ResolutionReason that resolve raises for the same
    placement, so an authoring surface never re-derives it.
    """

    status: BindingState
    reason: ResolutionReason | None


class _Binding(NamedTuple):
    """The selection facts of one placement, computed once for both public entry points."""

    configuration: ReusableLtiConfiguration | None
    status: BindingState
    reason: ResolutionReason | None
    external: bool = False


@dataclass(frozen=True)
class PlacementOverrideField:
    """One Appendix A row: its recorded label, its block field and its registration field."""

    adr_row: str
    block_field: str
    configuration_field: str


PLACEMENT_OVERRIDE_ALLOWLIST = {
    'launch_url': PlacementOverrideField(
        'Launch URL (currently LTI 1.1 URL)', 'launch_url', 'lti_1p1_launch_url',
    ),
    'lti_1p3_launch_url': PlacementOverrideField(
        'Launch URL', 'lti_1p3_launch_url', 'lti_1p3_launch_url',
    ),
    'display_name': PlacementOverrideField('Display Name', 'display_name', 'display_name'),
    'has_score': PlacementOverrideField('Enable Grading', 'has_score', 'enable_grading'),
    'weight': PlacementOverrideField('Grade Weight', 'weight', 'grade_weight'),
    'accept_grades_past_due': PlacementOverrideField(
        'Accept Grades After Due Date', 'accept_grades_past_due', 'accept_grades_after_due_date',
    ),
    'hide_launch': PlacementOverrideField('Hide External Tool', 'hide_launch', 'hide_external_tool'),
    'launch_target': PlacementOverrideField('Open Tool In', 'launch_target', 'open_tool_in'),
    'inline_height': PlacementOverrideField('In-Line Height', 'inline_height', 'inline_height'),
    'modal_height': PlacementOverrideField('Modal Height', 'modal_height', 'modal_height'),
    'modal_width': PlacementOverrideField('Modal Width', 'modal_width', 'modal_width'),
    'button_text': PlacementOverrideField('Launch Button Text', 'button_text', 'launch_button_text'),
    'enable_processors': PlacementOverrideField(
        'Send Extra Parameters', 'enable_processors', 'send_extra_parameters',
    ),
    'custom_parameters': PlacementOverrideField('Custom Parameters', 'custom_parameters', 'custom_parameters'),
}


@dataclass(frozen=True)
class ResolvedPlacement:
    """One placement's resolved settings, read-only.

    configuration is the selected registration and the only identity source: its version,
    credentials, signing material and tool identity are read from it, never from the block
    or the retained passport table. version is that registration's version. settings holds
    the effective value of every allowlisted field, keyed by the XBlock field name the
    placement override dictionary uses. external marks a placement in the external mode,
    which keeps its own identity and settings source and reports no version here: its caller
    reads the provider version, with the placement row as the historical fallback.
    """

    configuration: ReusableLtiConfiguration | None
    version: str | None
    external: bool
    settings: dict


class PublishedBinding(NamedTuple):
    """The registration a published placement selects, without its settings.

    A verification-only read publishes the keyset a registration already signed with, and
    a keyset carries no placement settings. configuration is the selected registration or
    None for an external placement, version is that registration's version, and external
    marks the mode that keeps its own identity source.
    """

    configuration: ReusableLtiConfiguration | None
    version: str | None
    external: bool


def resolve(block, *, require_active=True):
    """Resolve the placement the caller's block belongs to, on the caller's branch.

    Returns a ResolvedPlacement, or raises PlacementResolutionError: UnboundSelection when
    nothing is selected, UnresolvedRegistration for a malformed, nonexistent, inactive,
    incomplete or ineligible registration, and UnsupportedVersion when the registration has
    no usable LTI version. Never reads or writes another branch, the placement row, the
    derived foreign key or the retained passport table.

    require_active defaults to True: a deactivated registration is stale and cannot serve a
    launch or issue a token. A verification-only caller (checking an already-issued bearer
    token or a keyset for a message already sent) passes False to keep every other check
    (selection, existence, coverage, version, identity and completeness) and skips only
    the active gate. A keyset read, which needs no launch URL and no placement settings,
    uses resolve_published_binding instead. It is never a fallback to a draft or another
    row.
    """
    binding = _binding(block, require_active=require_active)
    if binding.external:
        return ResolvedPlacement(configuration=None, version=None, external=True, settings={})
    if binding.status is not BindingState.OK:
        raise _binding_error(binding, _usage_key(block))

    configuration = binding.configuration
    settings = _merged_settings(configuration, _placement_overrides(block))
    _require_launchable(configuration, _usage_key(block), settings)
    return ResolvedPlacement(
        configuration=configuration,
        version=configuration.version,
        external=False,
        settings=settings,
    )


def resolve_published(usage_key, *, require_active=True):
    """Resolve the published branch of a placement; the only entry service callbacks may use.

    A placement-addressed callback resolves the published block and never the draft, so a
    draft selection or override cannot reach a callback. A block with no published version
    raises MissingPublishedBlock; there is no draft fallback.

    require_active is the explicit verification opt-in: only a caller that verifies
    already-issued material (an existing bearer token) passes False. Every other check
    still applies, and launch/token issuance must keep the default True so a deactivated
    registration is denied. A keyset read, which needs no launch URL and no placement
    settings, uses resolve_published_binding instead.
    """
    return resolve(load_published_block(usage_key), require_active=require_active)


def resolve_published_binding(usage_key):
    """Resolve the published placement to the registration it selects, without its settings.

    A verification-only read publishes the keyset a registration already signed with, and
    a keyset has no placement settings. This returns the registration itself after the
    same binding checks resolve uses, except that it skips the active gate and every
    launch-only check: a deactivated or not-yet-launchable registration must still publish
    the key it already signed with. It never merges or even reads the placement override
    map, so malformed content overrides cannot hide a usable keyset. The identity itself is
    read by the caller (get_runtime_identity), so a missing or inconsistent one is denied
    there. A missing or unsupported location is a MissingPublishedBlock denial, never a
    substitute read.
    """
    block = load_published_block(usage_key)
    binding = _binding(block, require_active=False)
    if binding.external:
        return PublishedBinding(configuration=None, version=None, external=True)
    if binding.status is not BindingState.OK:
        raise _binding_error(binding, _usage_key(block))
    return PublishedBinding(
        configuration=binding.configuration,
        version=binding.configuration.version,
        external=False,
    )


def load_published_block(usage_key):
    """Return the published block of a placement, or raise the typed published-branch denial.

    The block is loaded once and handed to a resolution: a caller that must load it before
    an authorization decision resolves that same block afterwards instead of reloading the
    branch. A location with no published course branch is the MissingPublishedBlock denial.
    """
    block = compat.load_published_xblock(usage_key)
    if block is None:
        raise MissingPublishedBlock(usage_key)
    return block


def binding_status(block):
    """Return what the caller's block currently selects, without raising.

    The same single binding validation resolve uses, reported as values for authoring
    surfaces. An external placement has no selection to report and returns ok. Version and
    completeness are launch-only and are not reported here.
    """
    binding = _binding(block)
    return BindingStatus(binding.status, binding.reason)


def _binding(block, *, require_active=True):
    """Return the selection facts of one placement: read, look up, check active, check coverage.

    require_active=False is the verification-only opt-in: an inactive registration keeps
    its selection facts and still has to pass the coverage check.
    """
    if _is_external(block):
        return _Binding(configuration=None, status=BindingState.OK, reason=None, external=True)

    usage_key = _usage_key(block)
    selection = str(getattr(block, 'reusable_configuration_id', '') or '').strip()
    if not selection:
        return _Binding(configuration=None, status=BindingState.UNBOUND, reason=ResolutionReason.UNBOUND)
    try:
        passport_id = uuid.UUID(selection)
    except ValueError:
        return _Binding(configuration=None, status=BindingState.STALE, reason=ResolutionReason.MALFORMED)
    configuration = ReusableLtiConfiguration.objects.filter(passport_id=passport_id).first()
    if configuration is None:
        return _Binding(configuration=None, status=BindingState.STALE, reason=ResolutionReason.NONEXISTENT)
    if require_active and not configuration.is_active:
        return _Binding(configuration=configuration, status=BindingState.STALE, reason=ResolutionReason.INACTIVE)
    if not covers_course(configuration, getattr(usage_key, 'context_key', None)):
        return _Binding(
            configuration=configuration,
            status=BindingState.INELIGIBLE,
            reason=ResolutionReason.INELIGIBLE,
        )
    return _Binding(configuration=configuration, status=BindingState.OK, reason=None)


def _binding_error(binding, usage_key):
    """Return the typed error matching one failed binding fact."""
    if binding.reason is ResolutionReason.UNBOUND:
        return UnboundSelection(usage_key)
    return UnresolvedRegistration(binding.reason, usage_key)


def _is_external(block):
    """Return whether the block is in the external mode, which keeps its own sources."""
    return getattr(block, 'config_type', None) == EXTERNAL_CONFIG_TYPE


def _usage_key(block):
    """Return the placement's usage key."""
    return block.scope_ids.usage_id


def _placement_overrides(block):
    """Return the placement's authored override map, never None."""
    return dict(getattr(block, 'placement_overrides', None) or {})


def _merged_settings(configuration, overrides):
    """Return the allowlisted effective value of every row: override, else registration default.

    Only key presence in the override map decides; a present falsy value stays an override,
    and a key outside the allowlist is settings authority for nothing.
    """
    return {
        block_field: overrides[block_field] if block_field in overrides
        else getattr(configuration, entry.configuration_field)
        for block_field, entry in PLACEMENT_OVERRIDE_ALLOWLIST.items()
    }


def _require_launchable(configuration, usage_key, settings):
    """Raise the launch-only failure that keeps this registration from serving this launch.

    These are not binding states: the selection is valid and a reselect would not help.
    They are checked after the binding so an unbound or ineligible placement keeps its own
    more actionable reason.
    """
    if configuration.version not in SUPPORTED_VERSIONS:
        raise UnsupportedVersion(usage_key=usage_key)
    if not _is_complete(configuration, settings):
        raise UnresolvedRegistration(ResolutionReason.INCOMPLETE, usage_key)


def _is_complete(configuration, settings):
    """Return whether the registration can serve a launch with the resolved settings.

    Completeness is the registration's own material plus the effective launch URL, which an
    allowlisted placement override may supply. No value is compared with a default and
    nothing is generated, repaired or inferred here.
    """
    if not settings[LAUNCH_URL_FIELDS[configuration.version]]:
        return False
    if configuration.version == ReusableLtiConfiguration.LTI_1P1:
        return bool(configuration.lti_1p1_client_key) and bool(configuration.lti_1p1_client_secret)
    try:
        configuration.get_runtime_identity()
    except ReusableConfigurationUnavailable:
        return False
    return True

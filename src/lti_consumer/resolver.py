"""Resolve one placement's effective settings from the registration it selects.

- Reads only the branch the caller passes and writes nothing.
- The registration supplies version, identity and defaults; a placement overrides
  allowlisted fields by key presence in placement_overrides.
- A published read raises MissingPublishedBlock instead of falling back to the draft.
- External-mode placements carry only their authored provider reference and version.
- Binding states and launch-only failures are reported separately.
- The allowlist is docs/decisions/0009-reusable-lti-registrations-and-placement-binding.rst.
"""

import uuid
from dataclasses import dataclass
from enum import Enum
from typing import NamedTuple

from lti_consumer.exceptions import (
    MissingPublishedBlock,
    MissingServiceRow,
    PlacementResolutionError,
    ReusableConfigurationUnavailable,
    ResolutionReason,
    UnboundSelection,
    UnresolvedRegistration,
    UnsupportedVersion,
)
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

    ok: the selection names an existing, active registration that covers the destination.
    unbound: nothing is selected.
    stale: the selection cannot resolve at all (malformed, deleted or inactive), so the
    author may reselect.
    ineligible: the registration exists and is active, but its Creation Context does not
    cover the destination. This is reported separately from unbound.
    """

    OK = 'ok'
    UNBOUND = 'unbound'
    STALE = 'stale'
    INELIGIBLE = 'ineligible'


@dataclass(frozen=True)
class BindingStatus:
    """One placement's binding state, plus the reason when it is not ok.

    A missing version or missing registration material never makes status stale; resolve
    reports those as launch failures. reason is None exactly when status is ok, and
    otherwise the ResolutionReason resolve raises for the same placement, so an authoring
    surface does not derive it again.
    """

    status: BindingState
    reason: ResolutionReason | None


class _Binding(NamedTuple):
    """The selection facts of one placement, computed once for both public entry points."""

    configuration: ReusableLtiConfiguration | None
    status: BindingState
    reason: ResolutionReason | None
    external: bool = False
    external_config_id: str | None = None


@dataclass(frozen=True)
class PlacementOverrideField:
    """One allowlist row: its recorded label, its block field and its registration field."""

    adr_row: str
    block_field: str
    configuration_field: str


PLACEMENT_OVERRIDE_ALLOWLIST = {
    'launch_url': PlacementOverrideField(
        'Launch URL (LTI 1.1)', 'launch_url', 'lti_1p1_launch_url',
    ),
    'lti_1p3_launch_url': PlacementOverrideField(
        'Launch URL (LTI 1.3)', 'lti_1p3_launch_url', 'lti_1p3_launch_url',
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
    """One placement's resolved settings. Read-only.

    configuration is the selected registration and the only identity source: its version,
    credentials, signing material and tool identity are read from it, never from the block
    or the retained passport table. version is that registration's version. settings holds
    the effective value of every allowlisted field, keyed by the XBlock field name the
    override dictionary uses. external marks a placement in the external mode, which keeps
    its own identity and settings source: configuration is None, external_config_id is the
    provider reference the content authors and version is the block's own authored
    lti_version, which is the fallback a provider that omits its version leaves. The
    placement row's stored provider ID and version are never read, and the provider's own
    version is applied by the caller that reads the provider.
    """

    configuration: ReusableLtiConfiguration | None
    version: str | None
    external: bool
    settings: dict
    external_config_id: str | None = None


class PublishedBinding(NamedTuple):
    """The registration a published placement selects, without its settings.

    A verification-only read publishes the keyset a registration has already signed with,
    and a keyset carries no placement settings. configuration is the selected registration,
    or None for an external placement. version is that registration's version, and external
    marks the mode that keeps its own identity source: external_config_id is the provider
    reference the content authors and version is the block's authored fallback for a
    provider that omits its own.
    """

    configuration: ReusableLtiConfiguration | None
    version: str | None
    external: bool
    external_config_id: str | None = None


def resolve(block, *, require_active=True):
    """Resolve the placement the caller's block belongs to, on the caller's branch.

    Returns a ResolvedPlacement, or raises PlacementResolutionError: UnboundSelection when
    nothing is selected, UnresolvedRegistration for a malformed, nonexistent, inactive,
    incomplete or ineligible registration, and UnsupportedVersion when the registration has
    no usable LTI version. Only the caller's branch and the selected registration are read,
    and nothing is written.

    require_active defaults to True, so a deactivated registration cannot serve a launch or
    issue a token. A verification-only caller, checking an already-issued bearer token,
    passes False: selection, existence, coverage, version, identity and completeness are
    still checked, and only the active gate is skipped. A keyset read, which needs no launch
    URL and no placement settings, uses resolve_published_binding instead.

    An external placement reads only its authored provider reference and the block's own
    authored version, so a gradebook or authoring read needs no provider call and no
    placement row.
    """
    binding = _binding(block, require_active=require_active)
    if binding.external:
        return ResolvedPlacement(
            configuration=None,
            version=_authored_version(block),
            external=True,
            settings={},
            external_config_id=binding.external_config_id,
        )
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
    """Resolve the published branch of a placement. The only entry service callbacks may use.

    A callback addressed to a placement resolves the published block and never the draft, so
    a draft selection or override cannot reach it. A block with no published version raises
    MissingPublishedBlock; there is no draft fallback.

    require_active is the verification opt-in described in resolve. Launch and token
    issuance keep the default True, so a deactivated registration is denied.
    """
    return resolve(load_published_block(usage_key), require_active=require_active)


def resolve_published_binding(usage_key):
    """Return the registration a published placement selects, without its settings.

    A verification-only read publishes the keyset a registration has already signed with,
    and a keyset has no placement settings. The binding checks are the same as resolve's,
    except that the active gate and every launch-only check are skipped: a deactivated or
    not-yet-launchable registration must still publish the key it already signed with. The
    override map is never read, so malformed content overrides cannot hide a usable keyset.
    The caller reads the identity itself (get_runtime_identity), which denies a missing or
    inconsistent one. A missing or unsupported location raises MissingPublishedBlock rather
    than reading a substitute. An external placement reports the provider reference the
    content authors and the block's authored version, so the reader applies the provider's
    own version and key without reading the placement row.
    """
    block = load_published_block(usage_key)
    binding = _binding(block, require_active=False)
    if binding.external:
        return PublishedBinding(
            configuration=None,
            version=_authored_version(block),
            external=True,
            external_config_id=binding.external_config_id,
        )
    if binding.status is not BindingState.OK:
        raise _binding_error(binding, _usage_key(block))
    return PublishedBinding(
        configuration=binding.configuration,
        version=binding.configuration.version,
        external=False,
    )


def load_published_block(usage_key):
    """Return the published block of a placement, or raise the typed published-branch denial.

    The block is loaded once and handed to a resolution, so a caller that must load it
    before an authorization decision resolves that same block afterwards instead of
    reloading the branch. A location with no published course branch raises
    MissingPublishedBlock.
    """
    block = compat.load_published_xblock(usage_key)
    if block is None:
        raise MissingPublishedBlock(usage_key)
    return block


def binding_status(block):
    """Return what the caller's block currently selects, without raising.

    This is the binding validation resolve uses, reported as values for authoring surfaces.
    An external placement selects no registration and returns ok; resolve reports the provider
    reference it authors. Version and completeness are launch-only and are not reported here.
    """
    binding = _binding(block)
    return BindingStatus(binding.status, binding.reason)


def _binding(block, *, require_active=True):
    """Return the selection facts of one placement: read, look up, check active, check coverage.

    With require_active=False, an inactive registration keeps its selection facts and still
    has to pass the coverage check.
    """
    if _is_external(block):
        return _Binding(
            configuration=None,
            status=BindingState.OK,
            reason=None,
            external=True,
            external_config_id=_external_selection(block),
        )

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


def _external_selection(block):
    """Return the provider reference this content authors, never the placement row's copy."""
    return str(getattr(block, 'external_config', '') or '').strip()


def _authored_version(block):
    """Return the version the block itself authors, the fallback for an unversioned provider."""
    return str(getattr(block, 'lti_version', '') or '') or None


def _usage_key(block):
    """Return the placement's usage key."""
    return block.scope_ids.usage_id


def _placement_overrides(block):
    """Return the placement's authored override map, never None."""
    return dict(getattr(block, 'placement_overrides', None) or {})


def _merged_settings(configuration, overrides):
    """Return the allowlisted effective value of every row: override, else registration default.

    Only key presence in the override map decides. A present falsy value is still an
    override, and a key outside the allowlist changes no setting.
    """
    return {
        block_field: overrides[block_field] if block_field in overrides
        else getattr(configuration, entry.configuration_field)
        for block_field, entry in PLACEMENT_OVERRIDE_ALLOWLIST.items()
    }


def _require_launchable(configuration, usage_key, settings):
    """Raise the launch-only failure that keeps this registration from serving this launch.

    These are not binding states: the selection is valid and reselecting would not help.
    They run after the binding checks, so an unbound or ineligible placement keeps its own
    more actionable reason.
    """
    if configuration.version not in SUPPORTED_VERSIONS:
        raise UnsupportedVersion(usage_key=usage_key)
    if not _is_complete(configuration, settings):
        raise UnresolvedRegistration(ResolutionReason.INCOMPLETE, usage_key)


def _is_complete(configuration, settings):
    """Return whether the registration can serve a launch with the resolved settings.

    Completeness is the registration's own material plus the effective launch URL, which an
    allowlisted placement override may supply. No value is compared with a default, and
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

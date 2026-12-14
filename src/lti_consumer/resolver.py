"""Binding failures stay apart from launch failures, and a published read never falls back to the
draft.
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
    """An inactive registration reports as stale so authors are prompted to reselect."""

    OK = 'ok'
    UNBOUND = 'unbound'
    STALE = 'stale'
    INELIGIBLE = 'ineligible'


@dataclass(frozen=True)
class BindingStatus:
    """reason is None exactly when status is ok, so authoring surfaces never derive it themselves."""

    status: BindingState
    reason: ResolutionReason | None


class _Binding(NamedTuple):

    """Computed once so both public entry points see the same selection facts.
    """
    configuration: ReusableLtiConfiguration | None
    status: BindingState
    reason: ResolutionReason | None
    external: bool = False
    external_config_id: str | None = None


@dataclass(frozen=True)
class PlacementOverrideField:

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
    """The registration is the only identity source; the block and the retained passport table are not."""

    configuration: ReusableLtiConfiguration | None
    version: str | None
    external: bool
    settings: dict
    external_config_id: str | None = None


class PublishedBinding(NamedTuple):
    """A keyset read needs no placement settings, so none are carried."""

    configuration: ReusableLtiConfiguration | None
    version: str | None
    external: bool
    external_config_id: str | None = None


def resolve(block, *, require_active=True):
    """Raises a typed error rather than returning a placement that cannot serve a launch."""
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
    """A service callback must never see a draft selection or override."""
    return resolve(load_published_block(usage_key), require_active=require_active)


def resolve_published_binding(usage_key):
    """A registration that already signed must keep publishing its key even when it cannot serve a
    launch.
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
    """Loaded once so a caller can resolve that same block after an authorization decision."""
    block = compat.load_published_xblock(usage_key)
    if block is None:
        raise MissingPublishedBlock(usage_key)
    return block


def binding_status(block):
    """Returns a value instead of raising, for authoring surfaces that must report rather than fail."""
    binding = _binding(block)
    return BindingStatus(binding.status, binding.reason)


def _binding(block, *, require_active=True):
    """Verification skips only the active gate; coverage is still checked."""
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
    if binding.reason is ResolutionReason.UNBOUND:
        return UnboundSelection(usage_key)
    return UnresolvedRegistration(binding.reason, usage_key)


def _is_external(block):
    return getattr(block, 'config_type', None) == EXTERNAL_CONFIG_TYPE


def _external_selection(block):
    """The row's stored copy can be stale, so only the authored reference counts."""
    return str(getattr(block, 'external_config', '') or '').strip()


def _authored_version(block):
    """A provider that omits its version leaves the block's authored one."""
    return str(getattr(block, 'lti_version', '') or '') or None


def _usage_key(block):
    return block.scope_ids.usage_id


def _placement_overrides(block):
    return dict(getattr(block, 'placement_overrides', None) or {})


def _merged_settings(configuration, overrides):
    """A present falsy override masks the registration default; only key absence inherits it."""
    return {
        block_field: overrides[block_field] if block_field in overrides
        else getattr(configuration, entry.configuration_field)
        for block_field, entry in PLACEMENT_OVERRIDE_ALLOWLIST.items()
    }


def _require_launchable(configuration, usage_key, settings):
    """Reselecting would not help here, so these are launch failures and not binding states."""
    if configuration.version not in SUPPORTED_VERSIONS:
        raise UnsupportedVersion(usage_key=usage_key)
    if not _is_complete(configuration, settings):
        raise UnresolvedRegistration(ResolutionReason.INCOMPLETE, usage_key)


def _is_complete(configuration, settings):
    """The launch URL may come from an allowlisted override, so completeness reads the effective
    settings.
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

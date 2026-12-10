"""Decide whether a placement's published branch carries the same authored launch inputs.

A Studio author edits the draft branch, while the launch callback and every service callback
resolve the published branch, so a draft may start a launch only when the published branch
carries the same authored inputs. The comparison is over authored values: an override
stored on the draft counts even when it equals the registration default, so a draft storing
one diverges from a published branch storing none. A block already served from the
published branch is not read again. Nothing here writes; a published branch that cannot be
loaded counts as absent.
"""

import logging

from lti_consumer.plugin import compat

log = logging.getLogger(__name__)

# The block field that sets a PII sharing selection, paired with the registration field that
# stores it.
PII_SHARING_SELECTIONS = (
    ('ask_to_send_username', 'pii_share_username'),
    ('ask_to_send_full_name', 'pii_share_full_name'),
    ('ask_to_send_email', 'pii_share_email'),
)


def is_already_published(block):
    """Return whether ``block`` is already the published branch this runtime serves."""
    try:
        return compat.serves_the_published_branch(block)
    except Exception:  # pylint: disable=broad-except
        log.warning(
            "Could not read the modulestore branch setting; treating this branch as a draft.",
            exc_info=True,
        )
        return False


def serves_published(block, resolved):
    """Return whether the published branch of ``block`` carries the same authored launch inputs."""
    if is_already_published(block):
        return True
    try:
        published = compat.load_published_xblock(block.scope_ids.usage_id)
    except Exception:  # pylint: disable=broad-except
        log.warning("Could not load the published branch of %s", block.scope_ids.usage_id, exc_info=True)
        return False
    if published is None:
        return False
    # pylint: disable=import-outside-toplevel
    from lti_consumer.resolver import PLACEMENT_OVERRIDE_ALLOWLIST
    if (getattr(published, 'config_type', None) == 'external') != resolved.external:
        return False
    if not resolved.external:
        published_overrides = published.placement_overrides or {}
        overrides = block.placement_overrides or {}
        return (
            str(published.reusable_configuration_id or '').strip().lower() ==
            str(block.reusable_configuration_id or '').strip().lower() and
            all(
                published_overrides.get(name) == overrides.get(name)
                for name in PLACEMENT_OVERRIDE_ALLOWLIST
            )
        )
    return all(
        getattr(published, name, None) == getattr(block, name, None)
        for name in (
            'external_config',
            *PLACEMENT_OVERRIDE_ALLOWLIST,
            *(block_field for block_field, _ in PII_SHARING_SELECTIONS),
        )
    )

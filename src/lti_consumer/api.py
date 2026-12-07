"""
Python APIs used to handle LTI configuration and launches.

Some methods are meant to be used inside the XBlock, so they
return plaintext to allow easy testing/mocking.
"""

import json

from django.core.exceptions import ValidationError
from opaque_keys import InvalidKeyError
from opaque_keys.edx.keys import CourseKey, UsageKey

from lti_consumer.lti_1p3.constants import LTI_1P3_ROLE_MAP

from .exceptions import MissingPublishedBlock, MissingServiceRow
from .filters import get_external_config_from_filter
from .models import CourseAllowPIISharingInLTIFlag, LtiConfiguration, LtiDlContentItem
from .resolver import resolve, resolve_published
from .utils import (
    get_cache_key,
    get_data_from_cache,
    get_lms_lti_access_token_link,
    get_lms_lti_keyset_link,
    get_lms_lti_launch_link,
    get_lti_1p3_context_types_claim,
    get_lti_deeplinking_content_url,
)


def _get_config_by_config_id(config_id):
    """
    Gets the LTI config by its UUID config ID
    """
    return LtiConfiguration.objects.get(config_id=config_id)


def get_placement_configuration(block):
    """
    Return the block's existing placement service row.

    A runtime read never provisions: the row, its derived foreign key and the published
    usage index are created by the publishing path, never by a launch, a callback, a
    preview or a presentation read. A placement whose row is missing fails with its own
    typed error instead of being reported as an unresolved selection.
    """
    try:
        return LtiConfiguration.objects.get(location=block.scope_ids.usage_id)
    except LtiConfiguration.DoesNotExist as exc:
        raise MissingServiceRow(usage_key=block.scope_ids.usage_id) from exc


def get_placement_configuration_by_config_id(config_id):
    """Return the placement service row a callback addresses, without creating one."""
    try:
        return _get_config_by_config_id(config_id)
    except (LtiConfiguration.DoesNotExist, ValidationError) as exc:
        raise MissingServiceRow() from exc


def get_placement_configuration_by_usage_id(usage_id):
    """Return the placement service row a callback addresses by block, without creating one."""
    try:
        return LtiConfiguration.objects.get(location=UsageKey.from_string(str(usage_id)))
    except (LtiConfiguration.DoesNotExist, InvalidKeyError) as exc:
        raise MissingServiceRow(usage_key=usage_id) from exc


def resolve_published_placement(config_id):
    """
    Return the placement row and its published-branch resolution for a callback.

    A location-less row is a standalone service row, not an XBlock placement: it has no
    published branch to resolve, so the read fails with the published-branch error before
    any modulestore work instead of dereferencing a missing usage key. Standalone support
    is a release decision, never a fallback here.
    """
    placement = get_placement_configuration_by_config_id(config_id)
    if placement.location is None:
        raise MissingPublishedBlock(placement.location)
    return placement, resolve_published(placement.location)


def config_id_for_block(block):
    """
    Returns the externally facing config_id of the placement this block serves.

    The row is read, never created: no runtime read provisions service state. That ID is
    suitable for use in launch data or get_consumer.
    """
    return get_placement_configuration(block).config_id


def get_lti_consumer_for_block(block):
    """
    Return the LTI consumer the caller's branch resolves for this block.

    The block handed in is already from the branch being served, so a learner launch
    builds the published consumer while Studio preview builds the draft one.
    """
    return get_placement_configuration(block).get_lti_consumer(resolve(block))


def get_lti_consumer(config_id):
    """
    Retrieves the LTI Consumer instance for a placement-addressed service callback.

    A callback resolves the published branch only: a draft selection or override never
    reaches a service callback, and nothing is created or repaired on the way.
    """
    placement, resolved = resolve_published_placement(config_id)
    return placement.get_lti_consumer(resolved)


def get_lti_1p3_launch_info(launch_data, resolved):
    """
    Retrieves the Client ID, Keyset URL and other urls used to configure a LTI tool.

    ``resolved`` is the caller branch's resolved placement; the registration it names is
    the only identity source, so a setup URL never falls back to the derived foreign key or
    to the retained passport table.
    """
    # Retrieve LTI Config and consumer
    lti_config = get_placement_configuration_by_config_id(launch_data.config_id)
    lti_consumer = lti_config.get_lti_consumer(resolved)

    # Check if deep Linking is available, if so, add some extra context:
    # Deep linking launch URL, and if deep linking is already configured
    deep_linking_launch_url = None
    deep_linking_content_items = []

    deep_linking_enabled = lti_consumer.lti_dl_enabled()

    if deep_linking_enabled:
        launch_data.message_type = "LtiDeepLinkingRequest"
        deep_linking_launch_url = lti_consumer.prepare_preflight_url(
            launch_data,
        )

        # Retrieve LTI Content Items (if any was set up)
        dl_content_items = LtiDlContentItem.objects.filter(
            lti_configuration=lti_config
        )
        # Add content item attributes to context
        if dl_content_items.exists():
            deep_linking_content_items = [item.attributes for item in dl_content_items]

    # Display LTI launch information from external configuration,
    # if an external configuration is being used.
    if resolved.external:
        external_config = get_external_config_from_filter({}, lti_config.external_id)
        config_id = lti_config.external_id.replace(':', '/')
        client_id = external_config.get('lti_1p3_client_id')
        deployment_id = external_config.get('lti_1p3_deployment_id', "1")
    else:
        # Identity comes from the resolved registration only.
        identity = resolved.configuration.get_runtime_identity()
        config_id = resolved.configuration.passport_id
        client_id = identity.client_id
        deployment_id = identity.deployment_id

    # Return LTI launch information for end user configuration
    return {
        'client_id': client_id,
        'keyset_url': get_lms_lti_keyset_link(config_id),
        'deployment_id': deployment_id,
        'oidc_callback': get_lms_lti_launch_link(),
        'token_url': get_lms_lti_access_token_link(config_id),
        'deep_linking_launch_url': deep_linking_launch_url,
        'deep_linking_content_items':
            json.dumps(deep_linking_content_items, indent=4) if deep_linking_content_items else None,
    }


def get_lti_1p3_launch_start_url(
    launch_data,
    deep_link_launch=False,
    dl_content_id=None,
    resolved=None,
):
    """
    Computes and retrieves the LTI URL that starts the OIDC flow.

    A caller that already holds the caller branch's resolution passes it; a
    placement-addressed callback resolves the published branch instead.
    """
    placement, resolved = _launch_placement(launch_data, resolved)
    lti_consumer = placement.get_lti_consumer(resolved)

    # Include a message hint in the launch_data depending on LTI launch type
    # Case 1: Performs Deep Linking configuration flow. Triggered by staff users to
    # configure tool options and select content to be presented.
    if deep_link_launch:
        launch_data.message_type = "LtiDeepLinkingRequest"
    # Case 2: Perform a LTI Launch for `ltiResourceLink` content types, since they
    # need to use the launch mechanism from the callback view.
    elif dl_content_id:
        launch_data.deep_linking_content_item_id = dl_content_id

    # Prepare and return OIDC flow start url
    return lti_consumer.prepare_preflight_url(launch_data)


def _launch_placement(launch_data, resolved):
    """Return the placement row and the resolution a launch or callback serves."""
    if resolved is not None:
        return get_placement_configuration_by_config_id(launch_data.config_id), resolved
    return resolve_published_placement(launch_data.config_id)


def get_lti_1p3_content_url(
    launch_data,
    resolved=None,
):
    """
    Computes and returns which URL the LTI consumer should launch to.

    This can return:
    1. A LTI Launch link if:
        a. No deep linking is set
        b. Deep Linking is configured, but a single ltiResourceLink was selected.
    2. The Deep Linking content presentation URL if there's more than one
        Lti DL content in the database.
    """
    placement, resolved = _launch_placement(launch_data, resolved)

    # List content items
    content_items = placement.ltidlcontentitem_set.all()

    # If there's no content items, return normal LTI launch URL
    if not content_items.count():
        return get_lti_1p3_launch_start_url(launch_data, resolved=resolved)

    # If there's a single `ltiResourceLink` content, return the launch
    # url for that specific deep link
    if content_items.count() == 1 and content_items.get().content_type == LtiDlContentItem.LTI_RESOURCE_LINK:
        return get_lti_1p3_launch_start_url(
            launch_data,
            dl_content_id=content_items.get().id,
            resolved=resolved,
        )

    # If there's more than one content item, return content presentation URL
    return get_lti_deeplinking_content_url(placement.id, launch_data)


def get_deep_linking_data(deep_linking_id, config_id):
    """
    Retrieves deep linking attributes.

    Only works with a single line item, this is a limitation in the
    current content presentation implementation.
    """
    # Retrieve LTI Configuration
    lti_config = _get_config_by_config_id(config_id)
    # Only filter DL content item from content item set in the same LTI configuration.
    # This avoids a malicious user to input a random LTI id and perform LTI DL
    # content launches outside the scope of its configuration.
    content_item = lti_config.ltidlcontentitem_set.get(pk=deep_linking_id)
    return content_item.attributes


def get_lti_pii_sharing_state_for_course(course_key: CourseKey) -> bool:
    """
    Returns the status of PII sharing for the provided course.

    Args:
        course_key (CourseKey): Course key for the course to check for PII sharing

    Returns:
        bool: The state of PII sharing for this course for LTI.
    """
    return CourseAllowPIISharingInLTIFlag.current(course_key).enabled


def validate_lti_1p3_launch_data(launch_data):
    """
    Validate that the data in Lti1p3LaunchData are valid and raise an LtiMessageHintValidationFailure exception if they
    are not.

    The initializer of the Lti1p3LaunchData takes care of ensuring that required data is provided to the class. This
    utility method verifies that other requirements of the data are met.
    """
    validation_messages = []

    # The context claim is an object that composes properties about the context. The claim itself is optional, but if it
    # is provided, then the id property is required. Ensure that if any other of the other optional properties are
    # provided that the id property is also provided.
    if ((launch_data.context_type or launch_data.context_title or launch_data.context_label) and not
            launch_data.context_id):
        validation_messages.append(
            "The context_id attribute is required in the launch data if any optional context properties are provided."
        )

    if launch_data.user_role not in LTI_1P3_ROLE_MAP and launch_data.user_role is not None:
        validation_messages.append(f"The user_role attribute {launch_data.user_role} is not a valid user_role.")

    context_type = launch_data.context_type
    if context_type:
        try:
            get_lti_1p3_context_types_claim(context_type)
        except ValueError:
            validation_messages.append(
                f"The context_type attribute {context_type} in the launch data is not a valid context_type."
            )

    proctoring_launch_data = launch_data.proctoring_launch_data
    if (launch_data.message_type in ["LtiStartProctoring", "LtiEndAssessment"] and not
            proctoring_launch_data):
        validation_messages.append(
            "The proctoring_launch_data attribute is required if the message_type attribute is \"LtiStartProctoring\" "
            "or \"LtiEndAssessment\"."
        )

    if (proctoring_launch_data and launch_data.message_type == "LtiStartProctoring" and not
            proctoring_launch_data.start_assessment_url):
        validation_messages.append(
            "The proctoring_start_assessment_url attribute is required if the message_type attribute is "
            "\"LtiStartProctoring\"."
        )

    if validation_messages:
        return False, validation_messages
    else:
        return True, []


def get_end_assessment_return(user_id, resource_link_id):
    """
    Returns the end_assessment_return value stored in the cache. This can be used by applications to determine whether
    to invoke an LtiEndAssessment LTI launch.

    Arguments:
        * user_id: the database of the requesting User model instance
        * resource_link_id: the resource_link_id of the LTI link for the assessment
    """
    end_assessment_return_key = get_cache_key(
        app="lti",
        key="end_assessment_return",
        user_id=user_id,
        resource_link_id=resource_link_id,
    )
    cached_end_assessment_return = get_data_from_cache(end_assessment_return_key)

    return cached_end_assessment_return

"""
Template tags and helper functions for sanitizing html.
"""
from django import template
from lti_consumer.api import get_lti_1p3_launch_start_url

register = template.Library()


@register.simple_tag
def get_dl_lti_launch_url(content_item, launch_data, resolved):
    """
    Template tag to retrieve the LTI launch URL for `ltiResourceLink` content.

    Built from the same resolution the caller authorised, so it cannot address another
    placement.
    """
    return get_lti_1p3_launch_start_url(
        launch_data,
        dl_content_id=content_item.id,
        resolved=resolved,
    )

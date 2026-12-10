"""
XBlock implementation of the LTI (Learning Tools Interoperability) consumer specification.

Resources
---------

Background and detailed LTI specification can be found at:

    http://www.imsglobal.org/specs/ltiv1p1p1/implementation-guide

This module is based on the version 1.1.1 of the LTI specification by the
IMS Global authority. For authentication, it uses OAuth1.

When responding back to the LTI tool provider, we must issue a correct
response. Types of responses and their message payload is available at:

    Table A1.2 Interpretation of the 'CodeMajor/severity' matrix.
    http://www.imsglobal.org/gws/gwsv1p0/imsgws_wsdlBindv1p0.html

A resource to test the LTI protocol (PHP realization):

    http://www.imsglobal.org/developers/LTI/test/v1p1/lms.php

We have also begun to add support for LTI 1.2/2.0.  We will keep this
docstring in synch with what support is available.  The first LTI 2.0
feature to be supported is the REST API results service, see specification
at
http://www.imsglobal.org/lti/ltiv2p0/uml/purl.imsglobal.org/vocab/lis/v2/outcomes/Result/service.html

What is supported:
------------------

1.) Display of simple LTI in iframe or a new window.
2.) Multiple LTI components on a single page.
3.) The use of multiple LTI providers per course.
4.) Use of advanced LTI component that provides back a grade.
    A) LTI 1.1.1 XML endpoint
        a.) The LTI provider sends back a grade to a specified URL.
        b.) Currently only action "update" is supported. "Read", and "delete"
            actions initially weren't required.
    B) LTI 2.0 Result Service JSON REST endpoint
       (http://www.imsglobal.org/lti/ltiv2p0/uml/purl.imsglobal.org/vocab/lis/v2/outcomes/Result/service.html)
        a.) Discovery of all such LTI http endpoints for a course.  External tools GET from this discovery
            endpoint and receive URLs for interacting with individual grading units.
            (see lms/djangoapps/courseware/views.py:get_course_lti_endpoints)
        b.) GET, PUT and DELETE in LTI Result JSON binding
            (http://www.imsglobal.org/lti/ltiv2p0/mediatype/application/vnd/ims/lis/v2/result+json/index.html)
            for a provider to synchronize grades into edx-platform.  Reading, Setting, and Deleteing
            Numeric grades between 0 and 1 and text + basic HTML feedback comments are supported, via
            GET / PUT / DELETE HTTP methods respectively
"""

import logging
import math
import re
import urllib.parse
from collections import namedtuple
from copy import deepcopy
from dataclasses import replace
from importlib import import_module

import bleach
from django.conf import settings
from django.utils import timezone
from opaque_keys.edx.keys import CourseKey
from web_fragments.fragment import Fragment
from webob import Response
from xblock.core import List, Scope, String, XBlock
from xblock.fields import EXPLICITLY_SET, Boolean, Dict, Float, Integer
from xblock.validation import ValidationMessage

try:
    from xblock.utils.resources import ResourceLoader
    from xblock.utils.studio_editable import StudioEditableXBlockMixin
except ModuleNotFoundError:  # For backward compatibility with releases older than Quince.
    from xblockutils.resources import ResourceLoader
    from xblockutils.studio_editable import StudioEditableXBlockMixin

from . import published_branch
from .data import Lti1p3LaunchData
from .exceptions import LtiError, PlacementResolutionError, ReusableConfigurationUnavailable
from .fields import ResolvedGradingSwitch, ResolvedGradingWeight, declared_field, read_authored
from .filters import get_external_config_from_filter
from .lti_1p1.consumer import LTI_PARAMETERS, LtiConsumer1p1, parse_result_json
from .lti_1p1.oauth import log_authorization_header
from .outcomes import OutcomeService
from .plugin import compat
from .track import track_event
from .utils import (
    CUSTOM_PARAMETER_SEPARATOR,
    EXTERNAL_ID_REGEX,
    _,
    database_config_enabled,
    external_config_filter_enabled,
    external_multiple_launch_urls_enabled,
    external_user_id_1p1_launches_enabled,
    is_valid_custom_parameter,
    resolve_custom_parameter_template,
)

log = logging.getLogger(__name__)

DOCS_ANCHOR_TAG_OPEN = (
    "<a "
    "target='_blank' "
    "href='"
    "https://docs.openedx.org/en/latest/educators/concepts/exercise_tools/about_lti_component.html"
    "'>"
)
RESULT_SERVICE_SUFFIX_PARSER = re.compile(r"^user/(?P<anon_id>[\w-]+)", re.UNICODE)
LTI_1P1_ROLE_MAP = {
    'student': 'Student,Learner',
    'staff': 'Administrator',
    'instructor': 'Instructor',
}
# Catch a value enclosed by ${}, the value enclosed can contain any charater except "=".
CUSTOM_PARAMETER_TEMPLATE_REGEX = re.compile(r'^(\${[^%s]+})$' % CUSTOM_PARAMETER_SEPARATOR)


def parse_handler_suffix(suffix):
    """
    Parser function for HTTP request path suffixes

    parses the suffix argument (the trailing parts of the URL) of the LTI2.0 REST handler.
    must be of the form "user/<anon_id>".  Returns anon_id if match found, otherwise raises LtiError

    Arguments:
        suffix (unicode):  suffix to parse

    Returns:
        unicode: anon_id if match found

    Raises:
        LtiError if suffix cannot be parsed or is not in its expected form
    """
    if suffix:
        match_obj = RESULT_SERVICE_SUFFIX_PARSER.match(suffix)
        if match_obj:
            return match_obj.group('anon_id')
    # fall-through handles all error cases
    msg = _("No valid user id found in endpoint URL")
    log.info("[LTI]: %s", msg)
    raise LtiError(msg)


def valid_config_type_values(block):
    """
    Return a list of valid values for the config_type XBlock field.

    Always return "new" as a config_type value. Determine whether the "database" and "external" config_type values are
    valid value options, depending on the state of the appropriate toggle.
    """
    values = [
        {"display_name": _("New"), "value": "new"}
    ]

    if database_config_enabled(block.scope_ids.usage_id.context_key):
        values.append({"display_name": _("Database"), "value": "database"})

    if external_config_filter_enabled(block.scope_ids.usage_id.context_key):
        values.append({"display_name": _("Existing"), "value": "external"})

    return values


def launch_error_fragment(loader, error_msg):
    """
    Return the launch error page as a fragment.
    """
    fragment = Fragment()
    fragment.add_content(loader.render_django_template(
        '/templates/html/lti_launch_error.html',
        context={"error_msg": error_msg},
    ))
    return fragment


def launch_error_response(error_msg, status_code):
    """
    Return the launch error page as a plain HTML response.
    """
    template = ResourceLoader(__name__).render_django_template(
        '/templates/html/lti_launch_error.html',
        context={"error_msg": error_msg},
    )
    return Response(template, status=status_code, content_type='text/html')


# Legacy author-editable fields a reusable placement's registration owns. The resolver takes
# these from the registration defaults plus the placement's explicit overrides, so the block's
# own copies change nothing at launch. They remain a compatibility read interface for the
# cutover and for external placements.
REGISTRATION_OWNED_FIELDS = (
    # LTI version and the LTI 1.3 connection settings the registration carries.
    'lti_version',
    'lti_1p3_launch_url', 'lti_1p3_redirect_uris', 'lti_1p3_oidc_url',
    'lti_1p3_tool_key_mode', 'lti_1p3_tool_keyset_url', 'lti_1p3_tool_public_key',
    'lti_1p3_enable_nrps',
    'lti_advantage_deep_linking_enabled', 'lti_advantage_deep_linking_launch_url',
    'lti_advantage_ags_mode',
    # The 1.1 launch URL and the allowlisted presentation and grading fields, which a
    # placement authors as placement_overrides.
    'launch_url',
    'custom_parameters', 'launch_target', 'button_text', 'inline_height', 'modal_height',
    'modal_width', 'has_score', 'weight', 'hide_launch', 'accept_grades_past_due',
    'enable_processors',
    # The registration's PII sharing selections.
    'ask_to_send_username', 'ask_to_send_full_name', 'ask_to_send_email',
)

PLACEMENT_PRESENTATION_FIELDS = (
    'display_name',
    'launch_target',
    'hide_launch',
    'has_score',
    'weight',
    'button_text',
    'inline_height',
    'modal_height',
    'modal_width',
    'accept_grades_past_due',
)

_MAX_SCORE_NOT_GIVEN = object()

_BranchSnapshot = namedtuple('_BranchSnapshot', ['placement', 'resolved', 'consumer', 'serves_published'])

LTI_1P3_LAUNCH_UNAVAILABLE = (
    "An LTI 1.3 launch can only start from the published version of this component. "
    "Publish this component, then launch it from the LMS."
)

_OVERRIDE_VALUE_TYPES = (
    (Boolean, 'a boolean'),
    (Float, 'a number'),
    (Integer, 'a whole number'),
    (List, 'a list'),
    (String, 'a string'),
)

LaunchTargetOption = namedtuple('LaunchTargetOption', ['display_name', 'value'])


class LaunchTarget:
    """
    Constants for launch_target field options
    """
    IFRAME = LaunchTargetOption('Inline', 'iframe')
    MODAL = LaunchTargetOption('Modal', 'modal')
    NEW_WINDOW = LaunchTargetOption('New Window', 'new_window')


class ConfigurationReference(String):
    """Preserve explicit assignments even when equal to a cached blank default."""

    def __set__(self, xblock, value):
        super().__set__(xblock, value)
        self._mark_dirty(xblock, EXPLICITLY_SET)


def _override_entry_error(key, item):
    """Return why one authored override entry is not a usable override, or None.

    Each allowlisted value must have the type its block field declares and satisfy its
    declared values or bounds; a numeric value must be finite. Values are checked, never
    coerced: an explicit falsy override (``''``, ``False``, ``0``, ``[]``) is valid and
    stays as authored, and a key outside the allowlist is inert.
    """
    # pylint: disable=import-outside-toplevel
    from lti_consumer.resolver import PLACEMENT_OVERRIDE_ALLOWLIST

    if not isinstance(key, str):
        return "placement_overrides keys must be strings"
    if key not in PLACEMENT_OVERRIDE_ALLOWLIST:
        return None
    if item is None:
        return "Remove an override key to inherit; None is not an override"

    field = getattr(LtiConsumerXBlock, key, None)
    for field_class, description in _OVERRIDE_VALUE_TYPES:
        if not isinstance(field, field_class):
            continue
        if field_class is Boolean:
            valid = isinstance(item, bool)
        elif field_class is Float:
            valid = isinstance(item, (int, float)) and not isinstance(item, bool)
            if valid and isinstance(item, float) and not math.isfinite(item):
                return f"The {key} override must be a finite number."
            minimum = field.values.get('min') if isinstance(field.values, dict) else None
            if valid and minimum is not None and item < minimum:
                return f"The {key} override must be at least {minimum}."
        elif field_class is Integer:
            valid = isinstance(item, int) and not isinstance(item, bool)
        elif field_class is List:
            valid = isinstance(item, list)
            if valid and key == 'custom_parameters':
                valid = all(map(is_valid_custom_parameter, item))
        else:
            valid = isinstance(item, str)
        if not valid:
            return f"The {key} override must be {description}."
        choices = field.values if isinstance(field.values, (list, tuple)) else ()
        if choices and item not in {option['value'] for option in choices}:
            return f"The {key} override must be one of: {', '.join(option['value'] for option in choices)}."
        return None
    return None


class PlacementOverrides(Dict):
    """An authored override map: absent keys inherit, null values never do."""

    def enforce_type(self, value):
        """Validate an authored, imported, saved or exported map."""
        value = super().enforce_type(value)
        if value is None:
            raise ValueError("placement_overrides must be a dictionary, not None")
        for key, item in value.items():
            error = _override_entry_error(key, item)
            if error:
                raise ValueError(error)
        return value

    to_json = enforce_type

    def from_json(self, value):
        """Return the entries of a stored map this placement can serve, without raising.

        A map persisted before this validation existed is filtered instead of denied: an
        unusable entry is dropped, so that key inherits the registration default.
        """
        if not isinstance(value, dict):
            log.warning("Ignoring a stored placement_overrides value that is not a dictionary.")
            return {}
        usable = {}
        for key, item in value.items():
            error = _override_entry_error(key, item)
            if error is None:
                usable[key] = item
            else:
                log.warning("Ignoring a stored placement override that is not usable: %s", error)
        return usable


@XBlock.needs('i18n')
@XBlock.needs('rebind_user')
@XBlock.wants('user')
@XBlock.wants('settings')
@XBlock.wants('lti-configuration')
class LtiConsumerXBlock(StudioEditableXBlockMixin, XBlock):
    """
    This XBlock provides an LTI consumer interface for integrating
    third-party tools using the LTI specification.

    Except usual Xmodule structure it proceeds with OAuth signing.
    How it works::

    1. Get credentials from course settings.

    2.  There is minimal set of parameters need to be signed (presented for Vitalsource)::

            user_id
            oauth_callback
            lis_outcome_service_url
            lis_result_sourcedid
            launch_presentation_return_url
            lti_message_type
            lti_version
            roles
            *+ all custom parameters*

        These parameters should be encoded and signed by *OAuth1* together with
        `launch_url` and *POST* request type.

    3. Signing proceeds with client key/secret pair obtained from course settings.
        That pair should be obtained from LTI provider and set into course settings by course author.
        After that signature and other OAuth data are generated.

        OAuth data which is generated after signing is usual::

            oauth_callback
            oauth_nonce
            oauth_consumer_key
            oauth_signature_method
            oauth_timestamp
            oauth_version


    4. All that data is passed to form and sent to LTI provider server by browser via
        autosubmit via JavaScript.

        Form example::

            <form
                action="${launch_url}"
                name="ltiLaunchForm-${element_id}"
                class="ltiLaunchForm"
                method="post"
                target="ltiLaunchFrame-${element_id}"
                encType="application/x-www-form-urlencoded"
            >
                <input name="launch_presentation_return_url" value="" />
                <input name="lis_outcome_service_url" value="" />
                <input name="lis_result_sourcedid" value="" />
                <input name="lti_message_type" value="basic-lti-launch-request" />
                <input name="lti_version" value="LTI-1p0" />
                <input name="oauth_callback" value="about:blank" />
                <input name="oauth_consumer_key" value="${oauth_consumer_key}" />
                <input name="oauth_nonce" value="${oauth_nonce}" />
                <input name="oauth_signature_method" value="HMAC-SHA1" />
                <input name="oauth_timestamp" value="${oauth_timestamp}" />
                <input name="oauth_version" value="1.0" />
                <input name="user_id" value="${user_id}" />
                <input name="role" value="student" />
                <input name="oauth_signature" value="${oauth_signature}" />

                <input name="custom_1" value="${custom_param_1_value}" />
                <input name="custom_2" value="${custom_param_2_value}" />
                <input name="custom_..." value="${custom_param_..._value}" />

                <input type="submit" value="Press to Launch" />
            </form>

    5. LTI provider has same secret key and it signs data string via *OAuth1* and compares signatures.

        If signatures are correct, LTI provider redirects iframe source to LTI tool web page,
        and LTI tool is rendered to iframe inside course.

        Otherwise error message from LTI provider is generated.
    """

    block_settings_key = 'lti_consumer'
    i18n_js_namespace = 'XBlockLtiConsumerI18N'

    display_name = String(
        display_name=_("Display Name"),
        help=_(
            "Enter the name learners see for this component. This name may also appear in reports."
        ),
        scope=Scope.settings,
        default=_("LTI Consumer"),
    )
    description = String(
        display_name=_("Data Sharing Notice"),
        help=_(
            "Enter a short notice about the tool. Use this field to explain why learner data may be shared with it."
        ),
        default="",
        scope=Scope.settings
    )
    config_type = String(
        display_name=_("Configuration Type"),
        scope=Scope.settings,
        values_provider=valid_config_type_values,
        default="new",
        help=_(
            "Select 'New' to configure a new LTI Tool. If your admin has provided you with ID of an existing "
            "reusable tool configuration, select 'Existing' and enter it in the text field on the right."
        )
    )

    lti_version = String(
        display_name=_("LTI Version"),
        scope=Scope.settings,
        values=[
            {"display_name": "LTI 1.1/1.2", "value": "lti_1p1"},
            {"display_name": "LTI 1.3", "value": "lti_1p3"},
        ],
        default="lti_1p1",
        help=_(
            "Select the LTI version supported by your tool."
        ),
    )

    external_config = String(
        display_name=_("LTI Reusability ID"),
        scope=Scope.settings,
        help=_("Enter the ID of an existing reusable tool configuration."),
    )

    reusable_configuration_id = ConfigurationReference(
        display_name=_("Reusable configuration ID"),
        scope=Scope.settings,
        default="",
        help=_("The selected registration's passport ID. Blank means no selection."),
    )

    placement_overrides = PlacementOverrides(
        scope=Scope.settings,
        default={},
        enforce_type=True,
    )

    # LTI 1.3 fields
    lti_1p3_passport_id = String(
        display_name=_("LTI 1.3 configuration ID"),
        scope=Scope.settings,
        default="",
        help=_("ID of the reusable configuration that holds this tool's registration and keys.")
    )

    lti_1p3_launch_url = String(
        display_name=_("Launch URL"),
        default='',
        scope=Scope.settings,
        help=_(
            "Enter the launch URL for this tool. For LTI 1.3, this is the URL Open edX uses to launch the tool."
        ),
    )
    lti_1p3_oidc_url = String(
        display_name=_("Tool Initiate Login URL (OIDC)"),
        default='',
        scope=Scope.settings,
        help=_(
            "Enter the tool’s OIDC login initiation URL. Open edX uses this URL to start the LTI 1.3 login flow."
        ),
    )
    lti_1p3_redirect_uris = List(
        display_name=_("Registered Redirect URIs"),
        help=_(
            "Enter the redirect URIs this tool is allowed to use during login "
            'e.g. ["https://tool.com", "https://tool_deeplink.com"]. Leave this blank to use '
            "the launch URL and deep linking URL by default."
        ),
        scope=Scope.settings
    )

    lti_1p3_tool_key_mode = String(
        display_name=_("Tool Public Key Mode"),
        scope=Scope.settings,
        values=[
            {"display_name": "Public Key", "value": "public_key"},
            {"display_name": "Keyset URL", "value": "keyset_url"},
        ],
        default="public_key",
        help=_(
            "Choose how Open edX will get the tool’s public key for validating signed messages."
        ),
    )
    lti_1p3_tool_keyset_url = String(
        display_name=_("Tool Keyset URL"),
        default='',
        scope=Scope.settings,
        help=_(
            "Enter the URL of the tool’s JWK keyset. Open edX uses this URL to retrieve the "
            "public keys needed to validate signed messages."
        ),
    )
    lti_1p3_tool_public_key = String(
        display_name=_("Tool Public Key"),
        multiline_editor=True,
        default='',
        scope=Scope.settings,
        help=_(
            "Enter the tool’s public key in PEM format (starts with -----BEGIN PUBLIC KEY-----). "
            "Use this when the tool provides a static public key directly."
        ),
    )

    lti_1p3_enable_nrps = Boolean(
        display_name=_("Names & Roles (NRPS)"),
        help=_(
            "Enable this to allow the tool to access the names and roles of enrolled learners, "
            "if the tool supports NRPS."
        ),
        default=False,
        scope=Scope.settings
    )

    # Switch to enable/disable the LTI Advantage Deep linking service
    lti_advantage_deep_linking_enabled = Boolean(
        display_name=_("Deep linking"),
        help=_(
            "Enable this if you want to deep link content from within the tool, in Studio."
        ),
        default=False,
        scope=Scope.settings
    )
    lti_advantage_deep_linking_launch_url = String(
        display_name=_("Deep Linking Launch URL"),
        default='',
        scope=Scope.settings,
        help=_(
            "Enter the deep linking URL for this tool. If the tool does not specify one, enter the 'Launch URL' here."
        ),
    )
    lti_advantage_ags_mode = String(
        display_name=_("Assignment and Grades"),
        values=[
            {"display_name": _("Declarative"), "value": "declarative"},
            {"display_name": _("Programmatic"), "value": "programmatic"},
            {"display_name": _("Disabled"), "value": "disabled"},
        ],
        default='declarative',
        scope=Scope.settings,
        help=_(
            "Enable AGS and select functionality. 'Declarative' provides the tool with an existing line item. "
            "'Programmatic' allows tools to create and manage line items."
        ),
    )

    # LTI 1.1 fields
    lti_id = String(
        display_name=_("LTI Passport ID"),
        help=_(
            "Select the LTI passport ID for this tool. This is the ID of the LTI passport that "
            "you created on Advanced Settings page."
        ),
        default='',
        scope=Scope.settings
    )
    launch_url = String(
        display_name=_("LTI URL"),
        help=_(
            "Enter the launch URL for this tool. For LTI 1.1/1.2, this is the URL Open edX uses to launch the tool."
        ),
        default='',
        scope=Scope.settings
    )

    # Misc
    custom_parameters = List(
        display_name=_("Custom Parameters"),
        help=_(
            'Enter key-value pairs to send with each launch e.g. ["page=1", "color=white"].'
        ),
        scope=Scope.settings
    )
    launch_target = String(
        display_name=_("Open tool in"),
        help=_(
            "Choose how the tool opens for learners: inline in the page, in a modal, or in a new window."
        ),
        default=LaunchTarget.IFRAME.value,
        scope=Scope.settings,
        values=[
            {"display_name": LaunchTarget.IFRAME.display_name, "value": LaunchTarget.IFRAME.value},
            {"display_name": LaunchTarget.MODAL.display_name, "value": LaunchTarget.MODAL.value},
            {"display_name": LaunchTarget.NEW_WINDOW.display_name, "value": LaunchTarget.NEW_WINDOW.value},
        ],
    )
    button_text = String(
        display_name=_("Launch Button Text"),
        help=_(
            "Enter the label shown on the launch button when the tool opens in a modal or new window."
        ),
        default="",
        scope=Scope.settings
    )
    inline_height = Integer(
        display_name=_("Inline Height (px)"),
        help=_(
            "Enter the height of the inline iframe in pixels."
        ),
        default=800,
        scope=Scope.settings
    )
    modal_height = Integer(
        display_name=_("Modal Height (%)"),
        help=_(
            "Enter the modal height as a percentage of the browser window."
        ),
        default=80,
        scope=Scope.settings
    )
    modal_width = Integer(
        display_name=_("Modal Width (%)"),
        help=_(
            "Enter the modal width as a percentage of the browser window."
        ),
        default=80,
        scope=Scope.settings
    )
    has_score = ResolvedGradingSwitch(
        display_name=_("This activity is graded"),
        help=_("Enable this if the tool sends a numeric score back to Open edX."),
        default=False,
        scope=Scope.settings
    )
    weight = ResolvedGradingWeight(
        display_name=_("Grade Weight"),
        help=_(
            "Enter the maximum number of points for this component."
        ),
        default=1.0,
        scope=Scope.settings,
        values={"min": 0},
    )
    module_score = Float(
        help=_("The score kept in the xblock KVS -- duplicate of the published score in django DB"),
        default=None,
        scope=Scope.user_state
    )
    score_comment = String(
        help=_("Comment as returned from grader, LTI2.0 spec"),
        default="",
        scope=Scope.user_state
    )
    hide_launch = Boolean(
        display_name=_("Hide External Tool"),
        help=_(
            "Enable this to hide launch button and iframe so you use the component for grade sync etc."
        ),
        default=False,
        scope=Scope.settings
    )
    accept_grades_past_due = Boolean(
        display_name=_("Accept grades after due date"),
        help=_("Enable this to allow the tool to send grades after the due date has passed."),
        default=True,
        scope=Scope.settings
    )
    # Users will be presented with a message indicating that their e-mail/username would be sent to a third
    # party application. When "Open in New Page" is not selected, the tool automatically appears without any
    # user action.
    ask_to_send_username = Boolean(
        display_name=_("Share Username"),
        # Translators: This is used to request the user's username for a third party service.
        help=_("Enable this to send the learner’s username to the tool."),
        default=False,
        scope=Scope.settings
    )
    ask_to_send_full_name = Boolean(
        display_name=_("Share Full name"),
        # Translators: This is used to request the user's full name for a third party service.
        help=_("Enable this to send the learner’s full name to the tool."),
        default=False,
        scope=Scope.settings
    )
    ask_to_send_email = Boolean(
        display_name=_("Share Email"),
        # Translators: This is used to request the user's email for a third party service.
        help=_("Enable this to send the learner’s email address to the tool."),
        default=False,
        scope=Scope.settings
    )

    enable_processors = Boolean(
        display_name=_("Send extra parameters"),
        help=_("Enable this to send extra parameters (may contain PII). Consult site admin for details."),
        default=False,
        scope=Scope.settings
    )

    # Possible editable fields
    editable_field_names = (
        'display_name', 'description', 'config_type', 'lti_version', 'external_config',
        # LTI 1.3 variables
        'lti_1p3_launch_url', 'lti_1p3_redirect_uris', 'lti_1p3_oidc_url',
        'lti_1p3_tool_key_mode', 'lti_1p3_tool_keyset_url', 'lti_1p3_tool_public_key',
        'lti_1p3_enable_nrps',
        # LTI Advantage variables
        'lti_advantage_deep_linking_enabled', 'lti_advantage_deep_linking_launch_url',
        'lti_advantage_ags_mode',
        # LTI 1.1 variables
        'lti_id', 'launch_url',
        # Other parameters
        'custom_parameters', 'launch_target', 'button_text', 'inline_height', 'modal_height',
        'modal_width', 'has_score', 'weight', 'hide_launch', 'accept_grades_past_due',
        'ask_to_send_username', 'ask_to_send_full_name', 'ask_to_send_email', 'enable_processors',
    )

    # Author view
    has_author_view = True

    @staticmethod
    def workbench_scenarios():
        """
        Gather scenarios to be displayed in the workbench
        """
        scenarios = [
            ('LTI Consumer XBlock',
             '''<sequence_demo>
                    <lti_consumer
                        display_name="LTI Consumer - New Window"
                        lti_id="test"
                        description=""
                        ask_to_send_username="False"
                        ask_to_send_email="False"
                        enable_processors="True"
                        launch_target="new_window"
                        launch_url="https://saltire.lti.app/tool?norefresh" />

                    <lti_consumer
                        display_name="LTI Consumer - IFrame"
                        lti_id="test"
                        ask_to_send_username="False"
                        ask_to_send_email="False"
                        enable_processors="True"
                        description=""
                        launch_target="iframe"
                        launch_url="https://saltire.lti.app/tool?norefresh" />
                </sequence_demo>
             '''),
        ]
        return scenarios

    def _get_statici18n_js_url(self):
        """
        Return the JavaScript translation file provided by the XBlockI18NService.
        """
        if i18n_service := self.runtime.service(self, 'i18n'):
            if url_getter_func := getattr(i18n_service, 'get_javascript_i18n_catalog_url', None):
                if javascript_url := url_getter_func(self):
                    return javascript_url

        return None

    def validate_field_data(self, validation, data):
        # Validate custom parameters is a list.
        if not isinstance(data.custom_parameters, list):
            _ = self.runtime.service(self, "i18n").ugettext
            validation.add(ValidationMessage(ValidationMessage.ERROR, str(
                _("Custom Parameters must be a list")
            )))

        # Validate custom parameters format.
        if not all(map(is_valid_custom_parameter, data.custom_parameters)):
            _ = self.runtime.service(self, 'i18n').ugettext
            validation.add(ValidationMessage(ValidationMessage.ERROR, str(
                _('Custom Parameters should be strings in "x=y" format.'),
            )))

        # Validate the external config ID.
        if (
            data.config_type == 'external' and not
            (data.external_config and EXTERNAL_ID_REGEX.match(str(data.external_config)))
        ):
            _ = self.runtime.service(self, 'i18n').ugettext
            validation.add(ValidationMessage(ValidationMessage.ERROR, str(
                _('Reusable configuration ID must be set when using external config (Example: "x:y").'),
            )))

        # keyset URL and public key are mutually exclusive
        if data.lti_1p3_tool_key_mode == 'keyset_url':
            data.lti_1p3_tool_public_key = ''
        elif data.lti_1p3_tool_key_mode == 'public_key':
            data.lti_1p3_tool_keyset_url = ''

    def validate(self):
        """
        Validate this XBlock's configuration
        """
        validation = super().validate()
        _ = self.runtime.service(self, "i18n").ugettext
        # Check if lti_id exists in the LTI passports of the current course. (LTI 1.1 only)
        # This validation is just for the Unit page in Studio; we don't want to block users from saving
        # a new LTI ID before they've added it to advanced settings, but we do want to warn them about it.
        # If we put this check in validate_field_data(), the settings editor wouldn't let them save changes.
        course = self.course
        if course and self.config_type == "new" and self.lti_version == "lti_1p1" and self.lti_id:
            lti_passport_ids = [lti_passport.split(':')[0].strip() for lti_passport in course.lti_passports]
            if self.lti_id.strip() not in lti_passport_ids:
                validation.add(ValidationMessage(ValidationMessage.WARNING, str(
                    _("The specified LTI ID is not configured in this course's Advanced Settings.")
                )))
        return validation

    def get_settings(self):
        """
        Get the XBlock settings bucket via the SettingsService.
        """
        settings_service = self.runtime.service(self, 'settings')
        if settings_service:
            return settings_service.get_settings_bucket(self)

        return {}

    def get_parameter_processors(self, enable_processors=None):
        """
        Read the parameter processor functions from the settings and return their functions.

        enable_processors is the caller branch's resolved setting when the caller already
        resolved it. Without it the block's own field decides, as before: an explicit
        False, including a placement override, keeps the processors off.
        """
        if enable_processors is None:
            enable_processors = self.enable_processors
        if not enable_processors:
            return

        try:
            for path in self.get_settings().get('parameter_processors', []):
                module_path, func_name = path.split(':', 1)
                module = import_module(module_path)
                yield getattr(module, func_name)
        except Exception:
            log.exception('Something went wrong in reading the LTI XBlock configuration.')
            raise

    def get_pii_sharing_enabled(self, resolved=None):
        """
        Return whether this XBlock may display its PII fields and transmit learner PII.

        A reusable placement reads the course flag directly, without the configuration
        service: its privacy selections belong to the registration, so they can neither
        enable sharing for a course nor inherit the service's legacy grandfathering, and a
        runtime without the service still honours the flag. A reusable placement outside a
        course, or with no usable selection, shares nothing. An external placement keeps
        the block's fields and the historical service gate, whose absence allows sharing
        as before.

        resolved is the caller branch's resolution when the caller already has one.
        """
        if self.config_type != 'external' and str(self.reusable_configuration_id or '').strip():
            context_key = self.scope_ids.usage_id.context_key
            if not isinstance(context_key, CourseKey):
                return False
            # pylint: disable=import-outside-toplevel
            from lti_consumer.api import get_lti_pii_sharing_state_for_course
            return get_lti_pii_sharing_state_for_course(context_key)

        config_service = self.runtime.service(self, 'lti-configuration')
        if config_service:
            return config_service.configuration.lti_access_to_learners_editable(
                self.scope_ids.usage_id.context_key,
                any(self._get_pii_sharing_selections(resolved)),
            )

        return True

    def _get_pii_sharing_selections(self, resolved=None):
        """Return this branch's (username, full name, email) sharing selections as booleans.

        A reusable placement's selections are its registration's, so the block's own legacy
        fields are never read for it. An external placement keeps the block's fields, the
        only mode that authors them. A reusable placement without a resolution shares
        nothing, so an unusable selection never unlocks the course gate.
        """
        if resolved is not None:
            external = resolved.external
        else:
            external = self.config_type == 'external'

        if external:
            return tuple(
                bool(getattr(self, block_field))
                for block_field, _ in published_branch.PII_SHARING_SELECTIONS
            )

        if resolved is None:
            return (False, False, False)

        configuration = resolved.configuration
        return tuple(
            bool(getattr(configuration, config_field))
            for _, config_field in published_branch.PII_SHARING_SELECTIONS
        )

    def _selects_a_registration(self):
        """Return whether this placement takes its settings from a selected registration.

        An external placement keeps its own mode and authors those settings itself, and a
        block with no selection yet is not reusable content: its fields stay visible until
        the deferred Studio picker names a registration.
        """
        if self.config_type == 'external':
            return False
        return bool(str(self.reusable_configuration_id or '').strip())

    @property
    def editable_fields(self):
        """
        Return a list of editable fields that should be editable by the user. Any XBlock fields not included in the
        returned list are not available or visible to the user to be edited.

        Note that the Javascript in xblock_studio_view.js shows and hides various fields depending on the option
        currently selected for these fields. Because editable_fields defines a list of fields when that's used rendering
        the Studio edit view, it cannot support the dynamic experience we want the user to have when editing the XBlock.
        This property should return the set of all properties the user should be able to modify based on the current
        environment. For example, if the external_config_filter_enabled flag is not enabled, the external_config field
        should not be a part of editable_fields, because no user can edit this field in this case. On the other hand, if
        the currently selected config_type is 'database', the fields that are otherwise stored in the database should
        still be a part of editable_fields, because a user may select a different config_type from the menu, and we want
        those fields to become editable at that time. The Javascript will determine when to show or to hide a given
        field.

        Fields that are potentially filtered out include "config_type", "external_config", "ask_to_send_username",
        "ask_to_send_full_name", and "ask_to_send_email". A reusable placement also hides the fields its
        registration owns, since editing the block's copies changes nothing.
        """
        editable_fields = self.editable_field_names
        noneditable_fields = []

        is_database_config_enabled = database_config_enabled(self.scope_ids.usage_id.context_key)
        is_external_config_filter_enabled = external_config_filter_enabled(self.scope_ids.usage_id.context_key)

        # If neither additional config_types are enabled, do not display the "config_type" field to users, as "new" is
        # the only option and does not make sense without other options.
        if not is_database_config_enabled and not is_external_config_filter_enabled:
            noneditable_fields.append('config_type')

        # If the enable_external_config_filter is not enabled, do not display the "external_config" field to users.
        if not is_external_config_filter_enabled:
            noneditable_fields.append('external_config')

        # update the editable fields if this XBlock is configured to not to allow the
        # editing of 'ask_to_send_username', 'ask_to_send_full_name', and 'ask_to_send_email'.
        pii_sharing_enabled = self.get_pii_sharing_enabled()
        if not pii_sharing_enabled:
            noneditable_fields.extend([
                'ask_to_send_username',
                'ask_to_send_full_name',
                'ask_to_send_email',
                'description',
            ])

        if self._selects_a_registration():
            # These come from the registration, so the block's own copies would invite edits
            # that change nothing. Selecting a registration and authoring its overrides is a
            # later Studio surface.
            noneditable_fields.extend(REGISTRATION_OWNED_FIELDS)

        editable_fields = tuple(
            field
            for field in editable_fields
            if field not in noneditable_fields
        )

        return editable_fields

    @property
    def descriptor(self):
        """
        Returns this XBlock object.

        This is for backwards compatibility with the XModule API.
        Some LMS code still assumes a descriptor attribute on the XBlock object.
        """
        return self

    @property
    def context_id(self):
        """
        Return context_id.

        context_id is an opaque identifier that uniquely identifies the context (e.g., a course)
        that contains the link being launched.
        """
        return str(self.scope_ids.usage_id.context_key)

    @property
    def role(self):
        """
        Get system user role.
        """
        user = self.runtime.service(self, 'user').get_current_user()
        if not user.opt_attrs.get("edx-platform.is_authenticated"):
            raise LtiError(self.ugettext("Could not get user data for current request"))

        return user.opt_attrs.get('edx-platform.user_role', 'student')

    @property
    def user_is_staff(self):
        """
        Get system user's is_staff flag.
        """
        user = self.runtime.service(self, "user").get_current_user()
        return (
            user.opt_attrs.get("edx-platform.is_authenticated", False) and
            user.opt_attrs.get("edx-platform.user_is_staff", False)
        )

    @property
    def course(self):
        """
        Return course by course id.
        """
        return compat.get_course_by_id(self.scope_ids.usage_id.context_key)

    @property
    def lti_provider_key_secret(self):
        """
        Obtains client_key and client_secret credentials from current course.
        """
        course = self.course
        lti_passports = course.lti_passports if course else []
        for lti_passport in lti_passports:
            try:
                # NOTE While unpacking the lti_passport by using ":" as delimiter, first item will be lti_id,
                #  last item will be client_secret and the rest are considered as client_key.
                #  So you can have more than one colon for client_key.
                lti_id, *key, secret = [i.strip() for i in lti_passport.split(':')]
                if not key:
                    raise ValueError
                key = ':'.join(key)
            except ValueError as err:
                msg = self.ugettext(
                    'Could not parse LTI passport: {lti_passport!r}. Should be "id:key:secret" string.'
                ).format(lti_passport=lti_passport)
                raise LtiError(msg) from err

            if lti_id == self.lti_id.strip():
                return key, secret

        return '', ''

    @property
    def lms_user_id(self):
        """
        Returns the edx-platform database user id for the current user.
        """
        user_id = self.runtime.service(self, 'user').get_current_user().opt_attrs.get(
            'edx-platform.user_id', None)

        if user_id is None:
            raise LtiError(self.ugettext("Could not get user id for current request"))
        return user_id

    @property
    def anonymous_user_id(self):
        """
        Returns the opaque anonymous_student_id for the current user.
        This defaults to 'student' when testing in studio.
        It will return the proper anonymous ID in the LMS.
        """
        user_id = self.runtime.service(self, 'user').get_current_user().opt_attrs.get(
            'edx-platform.anonymous_user_id', None)

        if user_id is None:
            raise LtiError(self.ugettext("Could not get user id for current request"))
        return str(user_id)

    def get_icon_class(self):
        """ Returns the icon class """
        if self.graded and self.has_score:
            return 'problem'
        return 'other'

    @property
    def external_user_id(self):
        """
        Returns the opaque external user id for the current user.
        """
        user_id = self.runtime.service(self, 'user').get_external_user_id('lti')
        if user_id is None:
            raise LtiError(self.ugettext("Could not get user id for current request"))
        return str(user_id)

    def _get_lti_1p3_user_role(self):
        """
        Return effective LTI 1.3 user role, including supported forum roles.
        """
        role = self.role

        # Map Global staff to instance-admin LTI role set.
        if self.user_is_staff:
            return 'global_staff'

        # Keep privileged course roles unchanged.
        # `staff`, `instructor`, and `limited_staff` already map to stronger LTI roles
        # than forum roles like `Community TA` or `Group Moderator`, so forum role
        # should only override learner-like base roles.
        if role in {'staff', 'instructor', 'limited_staff'}:
            return role

        forum_role = compat.get_user_course_forum_role(
            self.lms_user_id,
            self.scope_ids.usage_id.context_key,
        )
        if forum_role in {'Community TA', 'Group Moderator'}:
            return forum_role

        return role

    def get_lti_1p1_user_id(self):
        """
        Returns the user ID to send to an LTI tool during an LTI 1.1/2.0 launch. If the
        enable_external_user_id_1p1_launches CourseWaffleFlag is enabled for the course, returns the external_user_id
        defined by the external_user_ids Djangoapp. Otherwise, returns the anonymous_user_id.

        This addresses cases where LTI tools require a static, opaque user_id that is consistent across contexts. On an
        opt-in basis, courses can be set up to send the external_user_id instead of the anonymous_user_id. Note that
        toggling this flag in a running course carries the risk of breaking the LTI integrations in the course. This
        flag should also only be enabled for new courses in which no LTI attempts have been made.
        """
        if external_user_id_1p1_launches_enabled(self.scope_ids.usage_id.context_key):
            return self.external_user_id

        return self.anonymous_user_id

    def get_lti_1p1_user_from_user_id(self, user_id):
        """
        Returns the user object associated with a user_id. This is used in LTI 1.1/2.0 integrations for calls to the
        LTI 1.1 Basic Outcomes service and the LTI 2.0 Results service. Tool Providers may make calls to this library's
        endpoints with a user identifier. This function returns a user object associated with that user identifier.

        The user identifier may be a course-anonymized user ID (i.e. the anonymous_user_id) or the global, consistent
        user ID (i.e. the external_user_id). This functions returns the correct User object.
        """
        if external_user_id_1p1_launches_enabled(self.scope_ids.usage_id.context_key):
            try:
                return compat.get_user_from_external_user_id(user_id)
            except LtiError:
                return None
        else:
            return self.runtime.service(self, 'user').get_user_by_anonymous_id(user_id)

    @property
    def resource_link_id(self):
        """
        This is an opaque unique identifier that the LTI Tool Consumer guarantees will be unique
        within the Tool Consumer for every placement of the link.

        If the tool / activity is placed multiple times in the same context,
        each of those placements will be distinct.

        This value will also change if the item is exported from one system or
        context and imported into another system or context.

        resource_link_id is a required LTI launch parameter.

        Example:  u'edx.org-i4x-2-3-lti-31de800015cf4afb973356dbe81496df'

        Hostname, edx.org,
        makes resource_link_id change on import to another system.

        Last part of location, location.name - 31de800015cf4afb973356dbe81496df,
        is random hash, updated by course_id,
        this makes resource_link_id unique inside single course.

        First part of location is tag-org-course-category, i4x-2-3-lti.

        Location.name itself does not change on import to another course,
        but org and course_id change.

        So together with org and course_id in a form of
        i4x-2-3-lti-31de800015cf4afb973356dbe81496df this part of resource_link_id:
        makes resource_link_id to be unique among courses inside same system.
        """
        return str(self.scope_ids.usage_id)

    @property
    def lis_result_sourcedid(self):
        """
        This field contains an identifier that indicates the LIS Result Identifier (if any)
        associated with this launch.  This field identifies a unique row and column within the
        TC gradebook.  This field is unique for every combination of context_id / resource_link_id / user_id.
        This value may change for a particular resource_link_id / user_id  from one launch to the next.
        The TP should only retain the most recent value for this field for a particular resource_link_id / user_id.
        This field is generally optional, but is required for grading.
        """
        return "{context}:{resource_link}:{user_id}".format(
            context=urllib.parse.quote(self.context_id),
            resource_link=self.resource_link_id,
            user_id=self.get_lti_1p1_user_id()
        )

    @property
    def outcome_service_url(self):
        """
        Return URL for storing grades.

        To test LTI on sandbox we must use http scheme.

        While testing locally and on Jenkins, mock_lti_server use http.referer
        to obtain scheme, so it is ok to have http(s) anyway.

        The scheme logic is handled in lms/lib/xblock/runtime.py
        """
        return self.runtime.handler_url(self, "outcome_service_handler", thirdparty=True).rstrip('/?')

    @property
    def result_service_url(self):
        """
        Return URL for results.

        To test LTI on sandbox we must use http scheme.

        While testing locally and on Jenkins, mock_lti_server use http.referer
        to obtain scheme, so it is ok to have http(s) anyway.

        The scheme logic is handled in lms/lib/xblock/runtime.py
        """
        return self.runtime.handler_url(self, "result_service_handler", thirdparty=True).rstrip('/?')

    def _get_prefixed_custom_parameters(self, custom_parameters, display_name):
        """
        Return the LTI 1.1 custom parameters one custom-parameter list describes.

        custom_parameters and display_name are the effective values of the caller's branch:
        a reusable placement passes its registration's values with its overrides applied,
        an external placement passes the block's own fields.
        """

        # parsing custom parameters to dict
        prefixed_parameters = {}
        if isinstance(custom_parameters, list):
            for custom_parameter in custom_parameters:
                try:
                    param_name, param_value = [p.strip() for p in custom_parameter.split('=', 1)]
                except ValueError as err:
                    _ = self.runtime.service(self, "i18n").ugettext
                    msg = self.ugettext(
                        'Could not parse custom parameter: {custom_parameter!r}. Should be "x=y" string.'
                    ).format(custom_parameter=custom_parameter)
                    raise LtiError(msg) from err

                # LTI specs: 'custom_' should be prepended before each custom parameter, as pointed in link above.
                if param_name not in LTI_PARAMETERS:
                    param_name = 'custom_' + param_name

                if CUSTOM_PARAMETER_TEMPLATE_REGEX.match(param_value):
                    param_value = resolve_custom_parameter_template(self, param_value)

                prefixed_parameters[param_name] = param_value

        prefixed_parameters['custom_component_display_name'] = str(display_name)

        if getattr(self, 'due', None):
            prefixed_parameters.update({
                'custom_component_due_date': self.due.strftime('%Y-%m-%d %H:%M:%S')
            })
            if self.graceperiod:
                prefixed_parameters.update({
                    'custom_component_graceperiod': str(self.graceperiod.total_seconds())
                })

        return prefixed_parameters

    @property
    def prefixed_custom_parameters(self):
        """
        Apply prefix to configured custom LTI parameters

        LTI provides a list of default parameters that might be passed as
        part of the POST data. These parameters should not be prefixed.
        Likewise, The creator of an LTI link can add custom key/value parameters
        to a launch which are to be included with the launch of the LTI link.
        In this case, we will automatically add `custom_` prefix before this parameters.
        See http://www.imsglobal.org/LTI/v1p1p1/ltiIMGv1p1p1.html#_Toc316828520

        This reads the block's own fields; a launch reads the caller branch's resolved
        settings and passes them to _get_prefixed_custom_parameters.
        """
        return self._get_prefixed_custom_parameters(self.custom_parameters, self.display_name)

    def is_past_due(self):
        """
        Is it now past this problem's due date, including grace period?
        """
        due_date = self.due
        if self.graceperiod is not None and due_date:
            close_date = due_date + self.graceperiod
        else:
            close_date = due_date
        return close_date is not None and timezone.now() > close_date

    def get_lti_consumer(self):
        """
        Returns a preconfigured LTI consumer depending on the value.

        If the block is configured to use LTI 1.1, set up a
        base LTI 1.1 consumer class.

        If the block is configured to use LTI 1.3, set up a
        base LTI 1.3 consumer class with all block related
        configuration services.

        This uses the LTI API to fetch the configuration
        from the models and instance the LTI client.

        This class does NOT store state between calls.
        """
        # Runtime import since this will only run in the
        # Open edX LMS/Studio environments.
        # pylint: disable=import-outside-toplevel
        from lti_consumer.api import get_lti_consumer_for_block

        return get_lti_consumer_for_block(self)

    def _with_effective_version(self, resolved):
        """Return the resolution carrying the authoring version this block's branch reports.

        A reusable placement's version is its registration's, already on the resolution. An
        external placement reports the provider's own version; its runtime dispatch instead
        uses the placement-row fallback, so the version and the built tool always agree.
        """
        if not resolved.external:
            return resolved
        return replace(resolved, version=self._get_external_version())

    def _get_external_version(self):
        """Return the version an external provider supplies, or None when it supplies none."""
        if not self.external_config:
            return None
        try:
            config = get_external_config_from_filter(
                {"course_key": self.scope_ids.usage_id.context_key},
                self.external_config,
            )
        except Exception:  # pylint: disable=broad-except
            log.exception(
                "Failed to resolve external config version for config_id=%s",
                self.external_config,
            )
            return None

        return config.get("version")

    def get_resolved_lti_version(self):
        """
        Return the LTI version this block's branch resolves, or None when it resolves none.

        A reusable placement takes its version from the selected registration; an external
        configuration keeps its own provider version. The block's own lti_version field is
        never a source, and an authoring surface gets None rather than an invented version.
        """
        # pylint: disable=import-outside-toplevel
        from lti_consumer.resolver import resolve

        try:
            resolved = resolve(self)
        except PlacementResolutionError:
            return None

        return self._with_effective_version(resolved).version

    def _get_branch_snapshot(self, expected_version=None):
        """Return this action's single caller-branch snapshot, or None for another version.

        One action resolves its branch once, so the effective version, the allowlisted
        settings and the built tool of one request all describe the same selection even if
        that selection changes concurrently. expected_version gates a version-specific
        action before a consumer is built: a reusable placement's service row is read only
        after that gate, while an external placement's row is read first, because its
        provider version falls back to the row's stored version. Resolution failures still
        raise.
        """
        # pylint: disable=import-outside-toplevel
        from lti_consumer.api import get_placement_configuration
        from lti_consumer.resolver import resolve

        resolved = resolve(self)
        placement = None
        if resolved.external:
            placement = get_placement_configuration(self)
            resolved = replace(resolved, version=placement.get_external_version())
        if expected_version is not None and resolved.version != expected_version:
            return None
        if placement is None:
            placement = get_placement_configuration(self)
        serves_published = (
            resolved.version != 'lti_1p3' or published_branch.serves_published(self, resolved)
        )
        return _BranchSnapshot(
            placement=placement,
            resolved=resolved,
            consumer=placement.get_lti_consumer(resolved, seed_declarative_line_item=serves_published),
            serves_published=serves_published,
        )

    def _get_effective_setting(self, resolved, name):
        """Return the effective value of one allowlisted setting for this branch.

        A reusable placement takes the registration's value with the placement's explicit
        override applied, so an overridden falsy value (an empty list, 0, False or an empty
        string) stays an override. An external placement keeps the block's own field, the
        only mode that authors these settings itself.
        """
        if resolved.external:
            # Read storage, not the live field: the live field resolves grading again for a
            # caller that already resolved this branch.
            return read_authored(self, name)
        return resolved.settings[name]

    @XBlock.json_handler
    def resolve_external_config_version(self, data, suffix=''):  # pylint: disable=unused-argument
        """
        Handler for Studio to resolve the LTI version for a given
        external config ID.  Returns only the version — no secrets
        from the external configuration are exposed.

        If the filter lookup raises (e.g. service unavailable), the
        exception is logged and a safe fallback response is returned
        so the Studio UI degrades gracefully.
        """
        config_id = data.get('config_id', '')
        if not config_id:
            return {'found': False, 'version': None}

        try:
            config = get_external_config_from_filter(
                {"course_key": self.scope_ids.usage_id.context_key},
                config_id,
            )
        except Exception:  # pylint: disable=broad-except
            log.exception(
                "Failed to resolve external config version for config_id=%s",
                config_id,
            )
            return {'found': False, 'version': None}

        version = config.get("version") if config else None
        return {'found': version is not None, 'version': version}

    def extract_real_user_data(self):
        """
        Extract and return real user data from the runtime
        """
        user = self.runtime.service(self, 'user').get_current_user()

        if not user.opt_attrs.get("edx-platform.is_authenticated"):
            raise LtiError(self.ugettext("Could not get user data for current request"))

        user_data = {
            'user_email': None,
            'user_username': None,
            'user_full_name': user.full_name,
            'user_language': None,
        }

        try:
            user_data['user_email'] = user.emails[0]
        except IndexError:
            user_data['user_email'] = None

        user_data['user_username'] = user.opt_attrs.get("edx-platform.username", None)
        user_data['user_language'] = user.opt_attrs.get("edx-platform.user_preferences", {}).get("pref-lang", None)

        return user_data

    def _add_author_view(self, context, loader, fragment, snapshot=None):
        """
        Adds the "author view" content to the given fragment.

        Assumes that the CSS/JS will be added by the caller. snapshot is the caller's
        single branch resolution when it already has one, so this render never resolves a
        second, possibly different, selection.
        """
        # Runtime import since this will only run in the
        # Open edX LMS/Studio environments.
        # pylint: disable=import-outside-toplevel
        from lti_consumer.api import get_lti_1p3_launch_info

        if not context:
            context = {}
        if snapshot is None:
            snapshot = self._get_branch_snapshot()

        if snapshot.serves_published:
            launch_data = self.get_lti_1p3_launch_data(snapshot.resolved, snapshot.placement.config_id)
            context.update(
                get_lti_1p3_launch_info(
                    launch_data,
                    snapshot.resolved,
                )
            )
        else:
            context.update(self._get_lti_1p3_author_configuration(snapshot.resolved, snapshot.placement))

        # Render template
        fragment.add_content(
            loader.render_django_template(
                '/templates/html/lti_1p3_studio.html',
                context,
                i18n_service=self.runtime.service(self, 'i18n')
            ),
        )
        if not snapshot.serves_published:
            self._add_launch_unavailable_notice(loader, fragment)
        return fragment

    def _get_lti_1p3_author_configuration(self, resolved, placement):
        """Return the registration information an author view shows without a launch.

        Identity and URLs come from the resolved registration or the placement's external
        provider, and nothing here prepares a preflight URL or caches launch data: a branch
        that may not start a launch still shows an author what to register in the tool.
        """
        # pylint: disable=import-outside-toplevel
        from lti_consumer.utils import (
            get_lms_lti_access_token_link,
            get_lms_lti_keyset_link,
            get_lms_lti_launch_link,
        )

        if resolved.external:
            external_config = placement.external_config
            config_id = placement.external_id.replace(':', '/')
            client_id = external_config.get('lti_1p3_client_id')
            deployment_id = external_config.get('lti_1p3_deployment_id', '1')
        else:
            identity = resolved.configuration.get_runtime_identity()
            config_id = resolved.configuration.passport_id
            client_id = identity.client_id
            deployment_id = identity.deployment_id

        return {
            'client_id': client_id,
            'keyset_url': get_lms_lti_keyset_link(config_id),
            'deployment_id': deployment_id,
            'oidc_callback': get_lms_lti_launch_link(),
            'token_url': get_lms_lti_access_token_link(config_id),
            'deep_linking_launch_url': None,
            'deep_linking_content_items': None,
        }

    def _add_launch_unavailable_notice(self, loader, fragment):
        """Add the explicit notice shown when this branch may not start an LTI 1.3 launch."""
        fragment.add_content(launch_error_fragment(loader, LTI_1P3_LAUNCH_UNAVAILABLE).content)

    def studio_view(self, context):
        """
        Get Studio View fragment
        """
        loader = ResourceLoader(__name__)

        course = self.course
        if course:
            lti_passport_ids = [lti_passport.split(':')[0].strip() for lti_passport in course.lti_passports]
        else:
            lti_passport_ids = []

        context = {
            'fields': {},
            'pii_sharing_enabled': self.get_pii_sharing_enabled(),
            'lti_passports': lti_passport_ids,
        }

        # Add editable fields to context
        for field_name in self.editable_fields:
            field = self.fields[field_name]  # pylint: disable=unsubscriptable-object
            field_info = self._make_field_info(field_name, field)
            if field_info is not None:
                context["fields"][field_name] = field_info

        # Compute effective LTI version once and reuse for both the template
        # context override and the JS context below.
        effective_lti_version = self.get_resolved_lti_version()

        # Override lti_version display value for external config
        # so Studio shows the effective version from the external config.
        if self.config_type == 'external' and 'lti_version' in context['fields']:
            context['fields']['lti_version']['value'] = effective_lti_version

        i18n_service = self.runtime.service(self, 'i18n')

        # ResourceLoader renders template from string, not Django loader-backed template.
        # Django `{% include %}` cannot resolve partial paths in this setup, so pre-render
        # partial templates here and inject safe HTML into wrapper template.
        context.update({
            'stepper_header_html': loader.render_django_template(
                '/templates/html/lti_studio_edit/_stepper_header.html',
                context=context,
                i18n_service=i18n_service,
            ),
            'step_setup_html': loader.render_django_template(
                '/templates/html/lti_studio_edit/_step_setup.html',
                context=context,
                i18n_service=i18n_service,
            ),
            'step_advantage_html': loader.render_django_template(
                '/templates/html/lti_studio_edit/_step_advantage.html',
                context=context,
                i18n_service=i18n_service,
            ),
            'step_review_html': loader.render_django_template(
                '/templates/html/lti_studio_edit/_step_review.html',
                context=context,
                i18n_service=i18n_service,
            ),
            'actions_html': loader.render_django_template(
                '/templates/html/lti_studio_edit/_actions.html',
                context=context,
                i18n_service=i18n_service,
            ),
        })

        fragment = Fragment()
        fragment.add_content(loader.render_django_template(
            '/templates/html/lti_studio_edit.html',
            context=context,
            i18n_service=i18n_service,
        ))

        fragment.add_css(loader.load_unicode('static/css/xblock_studio_view.css'))
        fragment.add_javascript(loader.load_unicode('static/js/xblock_studio_view.js'))

        js_context = {
            "EXTERNAL_MULTIPLE_LAUNCH_URLS_ENABLED": external_multiple_launch_urls_enabled(
                self.scope_ids.usage_id.course_key
            ),
            "editableFields": self.editable_fields,
            "effectiveLtiVersion": effective_lti_version,
            "currentExternalConfig": self.external_config,
            "rawLtiVersion": self.lti_version,
        }

        statici18n_js_url = self._get_statici18n_js_url()
        if statici18n_js_url:
            fragment.add_javascript_url(statici18n_js_url)

        fragment.initialize_js('LtiConsumerXBlockInitStudio', js_context)

        return fragment

    def author_view(self, context):
        """
        XBlock author view of this component.

        If using LTI 1.1 it shows a launch preview of the XBlock.
        If using LTI 1.3 it displays a fragment with parameters that
        need to be set on the LTI Tool to make the integration work.
        """
        # Render template
        fragment = Fragment()
        loader = ResourceLoader(__name__)
        try:
            snapshot = self._get_branch_snapshot()
            if snapshot.resolved.version == "lti_1p1":
                return self.student_view(context, snapshot)
            self._add_author_view(context, loader, fragment, snapshot)
        except (PlacementResolutionError, ReusableConfigurationUnavailable) as exc:
            return launch_error_fragment(loader, str(exc))

        fragment.add_css(loader.load_unicode('static/css/student.css'))
        fragment.add_javascript(loader.load_unicode('static/js/xblock_lti_consumer.js'))
        statici18n_js_url = self._get_statici18n_js_url()
        if statici18n_js_url:
            fragment.add_javascript_url(statici18n_js_url)
        fragment.initialize_js('LtiConsumerXBlock')
        return fragment

    @XBlock.supports("multi_device")
    def student_view(self, context, snapshot=None):
        """
        XBlock student view of this component.

        Makes a request to `lti_launch_handler` either
        in an iframe or in a new window depending on the
        configuration of the instance of this XBlock

        Arguments:
            context (dict): XBlock context

        Returns:
            xblock.fragment.Fragment: XBlock HTML fragment
        """
        fragment = Fragment()
        loader = ResourceLoader(__name__)
        context = context or {}
        try:
            if snapshot is None:
                snapshot = self._get_branch_snapshot()
            if snapshot.resolved.version == "lti_1p3" and not snapshot.serves_published:
                if settings.SERVICE_VARIANT != 'lms' and self.user_is_staff:
                    self._add_author_view(context, loader, fragment, snapshot)
                else:
                    self._add_launch_unavailable_notice(loader, fragment)
                return fragment
            context.update(self._get_context_for_template(snapshot))

            # Prepend the author view for LTI1.3 when rendering student view to staff users in Studio.
            # This is needed so course staff can see the author view parameters when configuring within Libraries v2
            if (settings.SERVICE_VARIANT != 'lms' and snapshot.resolved.version == "lti_1p3" and
                    self.user_is_staff):
                self._add_author_view(context, loader, fragment, snapshot)
        except (PlacementResolutionError, ReusableConfigurationUnavailable) as exc:
            return launch_error_fragment(loader, str(exc))

        fragment.add_content(loader.render_mako_template('/templates/html/student.html', context))

        fragment.add_css(loader.load_unicode('static/css/student.css'))
        fragment.add_javascript(loader.load_unicode('static/js/xblock_lti_consumer.js'))
        statici18n_js_url = self._get_statici18n_js_url()
        if statici18n_js_url:
            fragment.add_javascript_url(statici18n_js_url)
        fragment.initialize_js('LtiConsumerXBlock')
        return fragment

    @XBlock.handler
    def lti_launch_handler(self, request, suffix=''):  # pylint: disable=unused-argument
        """
        XBlock handler for launching LTI 1.1 tools.

        Displays a form which is submitted via Javascript
        to send the LTI launch POST request to the LTI
        provider.

        Arguments:
            request (xblock.django.request.DjangoWebobRequest): Request object for current HTTP request
            suffix (unicode): Request path after "lti_launch_handler/"

        Returns:
            webob.response: HTML LTI launch form
        """
        try:
            snapshot = self._get_branch_snapshot(expected_version='lti_1p1')
        except (PlacementResolutionError, ReusableConfigurationUnavailable) as err:
            return launch_error_response(str(err), 403)
        if snapshot is None:
            log.warning(
                "LTI 1.1 launch denied for %s: the resolved placement does not use LTI 1.1.",
                self.scope_ids.usage_id,
            )
            return launch_error_response(
                _("This placement is not configured for LTI 1.1 launches."),
                403,
            )
        lti_consumer = snapshot.consumer

        # Occassionally, users try to do an LTI launch while they are unauthenticated. It is not known why this occurs.
        # Sometimes, it is due to a web crawlers; other times, it is due to actual users of the platform. Regardless,
        # return a 400 response with an appropriate error template.
        try:
            real_user_data = self.extract_real_user_data()
            user_id = self.get_lti_1p1_user_id()
            role = self.role

            # Convert the LMS role into an LTI 1.1 role.
            role = LTI_1P1_ROLE_MAP.get(role, 'Student,Learner')

            result_sourcedid = self.lis_result_sourcedid
        # Fails if extract_real_user_data() fails
        except LtiError as err:
            return launch_error_response(err, 400)

        username = None
        full_name = None
        email = None

        # Send PII fields only if this XBlock is configured to allow the sending PII.
        pii_sharing_enabled = self.get_pii_sharing_enabled(snapshot.resolved)
        share_username, share_full_name, share_email = self._get_pii_sharing_selections(snapshot.resolved)
        if pii_sharing_enabled:
            if share_username and real_user_data['user_username']:
                username = real_user_data['user_username']
            if share_full_name and real_user_data['user_full_name']:
                full_name = real_user_data['user_full_name']
            if share_email and real_user_data['user_email']:
                email = real_user_data['user_email']

        lti_consumer.set_user_data(
            user_id,
            role,
            result_sourcedid=result_sourcedid,
            person_sourcedid=username,
            person_contact_email_primary=email,
            person_name_full=full_name,
        )

        course = self.course
        lti_consumer.set_context_data(
            self.context_id,
            course.display_name_with_default if course else "",
            course.display_org_with_default if course else "",
        )

        if self._get_effective_setting(snapshot.resolved, 'has_score'):
            lti_consumer.set_outcome_service_url(self.outcome_service_url)

        if real_user_data['user_language']:
            lti_consumer.set_launch_presentation_locale(real_user_data['user_language'])

        lti_consumer.set_custom_parameters(
            self._get_prefixed_custom_parameters(
                self._get_effective_setting(snapshot.resolved, 'custom_parameters'),
                self._get_effective_setting(snapshot.resolved, 'display_name'),
            )
        )

        for processor in self.get_parameter_processors(
            self._get_effective_setting(snapshot.resolved, 'enable_processors')
        ):
            try:
                default_params = getattr(processor, 'lti_xblock_default_params', {})
                lti_consumer.set_extra_claims(default_params)
                lti_consumer.set_extra_claims(processor(self) or {})
            except Exception:  # pylint: disable=broad-except
                # Log the error without causing a 500-error.
                # Useful for catching casual runtime errors in the processors.
                log.exception('Error in XBlock LTI parameter processor "%s"', processor)

        lti_parameters = lti_consumer.generate_launch_request(self.resource_link_id)

        # emit tracking event
        event = {
            'lti_version': lti_parameters.get('lti_version'),
            'user_roles': lti_parameters.get('roles'),
            'launch_url': lti_consumer.lti_launch_url,
        }
        track_event('xblock.launch_request', event)

        loader = ResourceLoader(__name__)
        context = self._get_context_for_template(snapshot)
        context.update({'lti_parameters': lti_parameters})
        template = loader.render_django_template('/templates/html/lti_launch.html', context)
        return Response(template, content_type='text/html')

    @XBlock.handler
    def lti_1p3_access_token(self, request, suffix=''):  # pylint: disable=unused-argument
        """
        XBlock handler for creating access tokens for the LTI 1.3 tool.
        This endpoint is only valid when a LTI 1.3 tool is being used.
        Returns:
            django.http.HttpResponse:
                Either an access token or error message detailing the failure.
                All responses are RFC 6749 compliant.
        References:
            Sucess: https://tools.ietf.org/html/rfc6749#section-4.4.3
            Failure: https://tools.ietf.org/html/rfc6749#section-5.2
        """
        # Runtime import because this can only be run in the LMS/Studio Django
        # environments. Importing the views on the top level will cause RuntimeErorr
        from lti_consumer.plugin.views import access_token_endpoint  # pylint: disable=import-outside-toplevel

        return access_token_endpoint(request, usage_id=str(self.scope_ids.usage_id))

    def _get_outcomes_snapshot(self):
        """Return this request's LTI 1.1 branch snapshot, or None when the branch is another version.

        Basic Outcomes and the result service are LTI 1.1 services: they verify the tool
        with the 1.1 credentials it was registered with, and only an LTI 1.1 consumer has
        them. The branch is resolved once and that one resolution decides the version
        before any consumer is built, so a concurrent selection change cannot hand a 1.3
        registration to a 1.1 service, and a denial builds nothing.
        """
        try:
            snapshot = self._get_branch_snapshot(expected_version='lti_1p1')
        except (PlacementResolutionError, ReusableConfigurationUnavailable) as exc:
            log.warning("LTI outcomes request denied for %s: %s", self.scope_ids.usage_id, exc)
            return None
        if snapshot is None:
            log.warning(
                "LTI outcomes request denied for %s: the resolved placement does not use LTI 1.1.",
                self.scope_ids.usage_id,
            )
            return None
        if not isinstance(snapshot.consumer, LtiConsumer1p1):
            log.warning(
                "LTI outcomes request denied for %s: the resolved tool is not an LTI 1.1 tool.",
                self.scope_ids.usage_id,
            )
            return None
        return snapshot

    @XBlock.handler
    def outcome_service_handler(self, request, suffix=''):  # pylint: disable=unused-argument
        """
        XBlock handler for LTI Outcome Service requests.

        Instantiates an `OutcomeService` instance to handle
        requests made by LTI providers to update a user's grade
        for this component.

        For details about the LTI Outcome Service see:
        https://www.imsglobal.org/specs/ltiomv1p0

        Arguments:
            request (xblock.django.request.DjangoWebobRequest): Request object for current HTTP request
            suffix (unicode): Request path after "outcome_service_handler/"

        Returns:
            webob.response: XML Outcome Service response
        """
        snapshot = self._get_outcomes_snapshot()
        if snapshot is None:
            return Response(status=404)

        outcome_service = OutcomeService(
            self,
            snapshot.consumer,
            accept_grades_past_due=self._get_effective_setting(snapshot.resolved, 'accept_grades_past_due'),
            max_score=self.max_score(snapshot.resolved),
        )
        try:
            return Response(outcome_service.handle_request(request), content_type="application/xml")
        except (PlacementResolutionError, ReusableConfigurationUnavailable) as exc:
            log.warning("LTI outcome request denied for %s: %s", self.scope_ids.usage_id, exc)
            return Response(status=404)

    @XBlock.handler
    def result_service_handler(self, request, suffix=''):
        """
        Handler function for LTI 2.0 JSON/REST result service.

        See http://www.imsglobal.org/lti/ltiv2p0/uml/purl.imsglobal.org/vocab/lis/v2/outcomes/Result/service.html
        An example JSON object:
        {
         "@context" : "http://purl.imsglobal.org/ctx/lis/v2/Result",
         "@type" : "Result",
         "resultScore" : 0.83,
         "comment" : "This is exceptional work."
        }
        For PUTs, the content type must be "application/vnd.ims.lis.v2.result+json".
        We use the "suffix" parameter to parse out the user from the end of the URL.  An example endpoint url is
        http://localhost:8000/courses/org/num/run/xblock/i4x:;_;_org;_num;_lti;_GUID/handler_noauth/lti_2_0_result_rest_handler/user/<anon_id>
        so suffix is of the form "user/<anon_id>"
        Failures result in 401, 404, or 500s without any body.  Successes result in 200.  Again see
        http://www.imsglobal.org/lti/ltiv2p0/uml/purl.imsglobal.org/vocab/lis/v2/outcomes/Result/service.html
        (Note: this prevents good debug messages for the client, so we might want to change this, or the spec)

        Arguments:
            request (xblock.django.request.DjangoWebobRequest):  Request object for current HTTP request
            suffix (unicode):  request path after "lti_2_0_result_rest_handler/".  expected to be "user/<anon_id>"

        Returns:
            webob.response:  response to this request.  See above for details.
        """
        snapshot = self._get_outcomes_snapshot()
        if snapshot is None:
            return Response(status=404)
        lti_consumer = snapshot.consumer
        lti_consumer.set_outcome_service_url(self.outcome_service_url)

        if settings.DEBUG:
            log_authorization_header(request, lti_consumer.oauth_key, lti_consumer.oauth_secret)

        if not self._get_effective_setting(snapshot.resolved, 'accept_grades_past_due') and self.is_past_due():
            return Response(status=404)  # have to do 404 due to spec, but 400 is better, with error msg in body

        try:
            anon_id = parse_handler_suffix(suffix)
        except LtiError:
            return Response(status=404)  # 404 because a part of the URL (denoting the anon user id) is invalid
        try:
            lti_consumer.verify_result_headers(request, verify_content_type=True)
        except LtiError:
            return Response(status=401)  # Unauthorized in this case.  401 is right

        user = self.get_lti_1p1_user_from_user_id(anon_id)
        if not user:  # that means we can't save to database, as we do not have real user id.
            msg = _("[LTI]: Real user not found against anon_id: {}").format(anon_id)
            log.info(msg)
            return Response(status=404)  # have to do 404 due to spec, but 400 is better, with error msg in body

        try:
            # Call the appropriate LtiConsumer1p1 method
            args = [lti_consumer, user]
            if request.method == 'PUT':
                args.extend([request.body, self.max_score(snapshot.resolved)])
            response_body = getattr(
                self,
                f"_result_service_{request.method.lower()}"
            )(*args)
        except (AttributeError, LtiError):
            return Response(status=404)

        return Response(
            json_body=response_body,
            content_type=LtiConsumer1p1.CONTENT_TYPE_RESULT_JSON,
        )

    def _result_service_get(self, lti_consumer, user):
        """
        Helper request handler for GET requests to LTI 2.0 result endpoint

        GET handler for lti_2_0_result.  Assumes all authorization has been checked.

        Arguments:
            lti_consumer (lti_consumer.lti_1p1.LtiConsumer1p1):  LtiConsumer object that manages Lti1.1 interaction
            user (django.contrib.auth.models.User):  Actual user linked to anon_id in request path suffix

        Returns:
            dict:  response to this request as dictated by the LtiConsumer
        """
        self.runtime.service(self, 'rebind_user').rebind_noauth_module_to_user(self, user)
        args = []
        # `is not None`, not a truthiness check: a `module_score` of 0 is a graded score.
        if self.module_score is not None:
            args.extend([self.module_score, self.score_comment])
        return lti_consumer.get_result(*args)

    def _result_service_delete(self, lti_consumer, user):
        """
        Helper request handler for DELETE requests to LTI 2.0 result endpoint

        DELETE handler for lti_2_0_result.  Assumes all authorization has been checked.

        Arguments:
            lti_consumer (lti_consumer.lti_1p1.LtiConsumer1p1):  LtiConsumer object that manages Lti1.1 interaction
            user (django.contrib.auth.models.User):  Actual user linked to anon_id in request path suffix

        Returns:
            dict:  response to this request as dictated by the LtiConsumer
        """
        self.clear_user_module_score(user)
        return lti_consumer.delete_result()

    def _result_service_put(self, lti_consumer, user, result_json, max_score=_MAX_SCORE_NOT_GIVEN):
        """
        Helper request handler for PUT requests to LTI 2.0 result endpoint

        PUT handler for lti_2_0_result.  Assumes all authorization has been checked.

        Arguments:
            lti_consumer (lti_consumer.lti_1p1.LtiConsumer1p1):  LtiConsumer object that manages Lti1.1 interaction
            request (xblock.django.request.DjangoWebobRequest):  Request object
            real_user (django.contrib.auth.models.User):  Actual user linked to anon_id in request path suffix
            max_score (float):  this request's already-resolved maximum; resolved here when
                the caller does not supply one

        Returns:
            dict:  response to this request as dictated by the LtiConsumer
        """
        score, comment = parse_result_json(result_json)

        if score is None:
            # According to http://www.imsglobal.org/lti/ltiv2p0/ltiIMGv2p0.html#_Toc361225514
            # PUTting a JSON object with no "resultScore" field is equivalent to a DELETE.
            self.clear_user_module_score(user)
        else:
            if max_score is _MAX_SCORE_NOT_GIVEN:
                max_score = self.max_score()
            self.set_user_module_score(user, score, max_score, comment)
        return lti_consumer.put_result()

    def max_score(self, resolved=None):
        """
        Returns the configured number of possible points for this component.

        A resolvable reusable placement takes its grading switch and weight from its
        registration with the placement's explicit overrides applied, so the gradebook and
        the tool see the same maximum. A gradebook read resolves settings only: it never
        reads the placement row and never builds a consumer, so it cannot provision
        anything.

        Arguments:
            resolved (ResolvedPlacement): the caller branch's resolution when the caller
                already has one, so a handler never resolves grading twice.

        Returns:
            float: The number of possible points for this component, or None when the
                placement is ungraded or has no authoritative grading settings
        """
        has_score, weight = self._get_grading_settings(resolved)
        return weight if has_score else None

    def _get_grading_settings(self, resolved=None):
        """Return the (has_score, weight) this block serves, or (None, None) when it has none.

        It resolves settings only, so a gradebook read never looks up the service row,
        builds a consumer or provisions AGS. An explicit override decides on presence, not
        truthiness, so a placement that turns grading off or sets a zero weight is graded
        exactly that way. An unusable reusable placement has no authoritative grading
        settings and is reported ungraded instead of falling back to the block's own
        fields. An external placement keeps the block's own grading fields, which is the
        only mode that authors them; storage is read because the live field takes this
        method's answer and must not re-enter it.
        """
        # pylint: disable=import-outside-toplevel
        from lti_consumer.resolver import resolve

        if resolved is None:
            try:
                resolved = resolve(self)
            except (PlacementResolutionError, ReusableConfigurationUnavailable) as exc:
                log.info("No authoritative grading settings for %s: %s", self.scope_ids.usage_id, exc)
                return None, None
        if resolved.external:
            return read_authored(self, 'has_score'), read_authored(self, 'weight')
        return resolved.settings['has_score'], resolved.settings['weight']

    def clear_user_module_score(self, user):
        """
        Clears the module user state, including grades and comments, and also scoring in db's courseware_studentmodule

        Arguments:
            user (django.contrib.auth.models.User):  Actual user whose module state is to be cleared

        Returns:
            nothing
        """
        self.set_user_module_score(user, None, None)

    def set_user_module_score(self, user, score, max_score, comment=''):
        """
        Sets the module user state, including grades and comments, and also scoring in db's courseware_studentmodule

        Arguments:
            user (django.contrib.auth.models.User):  Actual user whose module state is to be set
            score (float):  user's numeric score to set.  Must be in the range [0.0, 1.0]
            max_score (float):  max score that could have been achieved on this module
            comment (unicode):  comments provided by the grader as feedback to the student

        Returns:
            nothing
        """
        if score is not None and max_score is not None:
            scaled_score = score * max_score
        else:
            scaled_score = None

        self.runtime.service(self, 'rebind_user').rebind_noauth_module_to_user(self, user)

        # have to publish for the progress page...
        self.runtime.publish(
            self,
            'grade',
            {
                'value': scaled_score,
                'max_value': max_score,
                'user_id': user.id,
            },
        )
        self.module_score = scaled_score
        self.score_comment = comment

    def _get_lti_launch_url(self, consumer, version=None) -> str:
        """
        Return the LTI 1.1 launch URL the resolved registration and its overrides describe.

        The block's own launch_url field is not a source. The lti_launch_url property only
        exists on the LtiConsumer1p1, so it is read on that consumer class only. version is
        the caller's snapshot version when it already resolved one.
        """
        if version is None:
            version = self.get_resolved_lti_version()
        if consumer and version == "lti_1p1":
            return consumer.lti_launch_url

        return ''

    def get_lti_1p3_custom_parameters(self, resolved=None):
        """
        Parses XBlock custom_parameters field values to use on LTI 1.3 launch data.
        This allows us to transform the list items on the custom_parameters field into a dictionary of
        custom parameters, it will also resolve any dynamic custom parameter present on the field.

        resolved is the caller branch's resolution when the caller already has one: the
        custom-parameter list and the processor switch are then that branch's effective
        values, and an explicit empty list or disabled switch stays exactly that. Without
        it the block's own fields decide, as before.

        Returns:
            dict: Parsed custom_parameters dictionary
        """
        if resolved is None:
            custom_parameter_list = self.custom_parameters
            enable_processors = self.enable_processors
        else:
            custom_parameter_list = self._get_effective_setting(resolved, 'custom_parameters')
            enable_processors = self._get_effective_setting(resolved, 'enable_processors')

        custom_parameters = {}

        # Get site-wide extra parameters from processor functions.
        for processor in self.get_parameter_processors(enable_processors):
            try:
                default_params = getattr(processor, 'lti_xblock_default_params', {})
                custom_parameters.update(default_params)
                custom_parameters.update(processor(self) or {})
            except Exception:  # pylint: disable=broad-except
                # Log the error without causing a 500-error.
                # Useful for catching casual runtime errors in the processors.
                log.exception('Error in XBlock LTI parameter processor "%s"', processor)

        for parameter in custom_parameter_list:
            # Split parameter into key, value and remove leading, trailing spaces.
            key, value = map(str.strip, parameter.split(CUSTOM_PARAMETER_SEPARATOR, 1))

            # Resolve custom parameter template value.
            if CUSTOM_PARAMETER_TEMPLATE_REGEX.match(value):
                value = resolve_custom_parameter_template(self, value)

            custom_parameters.update({key: value})

        return custom_parameters

    def get_lti_1p3_launch_data(self, resolved=None, config_id=None):
        """
        Return an instance of Lti1p3LaunchData, containing necessary data for an LTI 1.3 launch.

        resolved and config_id are the caller's single branch snapshot when it already has
        one, so one launch describes one selection. Without them this resolves the caller's
        branch and reads the placement row itself.
        """
        # Runtime import since this will only run in the
        # Open edX LMS/Studio environments.
        # TODO: Replace this with a more appropriate API function that is intended for public use.
        # pylint: disable=import-outside-toplevel
        from lti_consumer.api import config_id_for_block
        from lti_consumer.resolver import resolve
        if resolved is None:
            resolved = self._with_effective_version(resolve(self))
        if config_id is None:
            config_id = config_id_for_block(self)

        location = self.scope_ids.usage_id
        course_key = str(location.context_key)

        username = None
        full_name = None
        email = None

        pii_sharing_enabled = self.get_pii_sharing_enabled(resolved)
        share_username, share_full_name, share_email = self._get_pii_sharing_selections(resolved)
        if pii_sharing_enabled:
            user_data = self.extract_real_user_data()

            if share_username and user_data['user_username']:
                username = user_data['user_username']
            if share_full_name and user_data['user_full_name']:
                full_name = user_data['user_full_name']
            if share_email and user_data['user_email']:
                email = user_data['user_email']

        launch_data = Lti1p3LaunchData(
            user_id=self.lms_user_id,
            user_role=self._get_lti_1p3_user_role(),
            config_id=config_id,
            resource_link_id=self.resource_link_id,
            external_user_id=self.external_user_id,
            preferred_username=username,
            name=full_name,
            email=email,
            launch_presentation_document_target="iframe",
            context_id=course_key,
            context_type=["course_offering"],
            context_title=self.get_context_title(),
            context_label=course_key,
            custom_parameters=self.get_lti_1p3_custom_parameters(resolved),
        )

        return launch_data

    def get_context_title(self):
        """
        Return the title attribute of the context_claim for LTI 1.3 launches. This information is included in the
        launch_data query or form parameter of the LTI 1.3 third-party login initiation request.
        """
        course = self.course
        return " - ".join([
            course.display_name_with_default if course else "",
            course.display_org_with_default if course else "",
        ])

    def _get_lti_block_launch_handler(self, snapshot):
        """
        Return the LTI block launch handler for one branch snapshot.

        The snapshot carries the version and the placement the form URL must address, so the
        handler never resolves a second selection for the same render.
        """
        if snapshot.resolved.version == 'lti_1p1':
            return self.runtime.handler_url(self, 'lti_launch_handler').rstrip('/?')

        if not snapshot.serves_published:
            return ''

        launch_data = self.get_lti_1p3_launch_data(snapshot.resolved, snapshot.placement.config_id)

        # Retrieve and set LTI 1.3 Launch start URL on the caller's own branch.
        # pylint: disable=import-outside-toplevel
        from lti_consumer.api import get_lti_1p3_content_url
        return get_lti_1p3_content_url(launch_data, snapshot.resolved)

    def _get_lti_1p3_launch_url(self, consumer, version=None):
        """
        Return the LTI 1.3 launch URL the resolved registration and its overrides describe.

        The block's own lti_1p3_launch_url field is not a source: the registration owns the
        default and an explicit placement override may replace it. version is the caller's
        snapshot version when it already resolved one.
        """
        if version is None:
            version = self.get_resolved_lti_version()
        if consumer and version == 'lti_1p3':
            return consumer.launch_url

        return ''

    def _get_presentation_settings(self, resolved):
        """Return the allowlisted presentation values this branch renders, keyed by field name.

        A reusable placement renders the registration's values with the placement's own
        explicit overrides applied, so an override that hides the tool, turns grading off,
        sets a zero weight or empties the button text is rendered exactly that way. An
        external placement keeps the block's own presentation fields, the only mode that
        authors them itself.
        """
        return {
            name: self._get_effective_setting(resolved, name)
            for name in PLACEMENT_PRESENTATION_FIELDS
        }

    def _get_context_for_template(self, snapshot=None):
        """
        Returns the context dict for LTI templates.

        snapshot is the caller's single branch resolution when it already has one, so the
        launch URLs, the form URL and every allowlisted presentation value of one render
        describe the same selection even if it changes concurrently. Without it the caller
        branch is resolved here, once.

        Arguments:
            snapshot (_BranchSnapshot): optional caller-branch snapshot

        Returns:
            dict: Context variables for templates
        """
        # For more context on ALLOWED_TAGS and ALLOWED_ATTRIBUTES
        # Look into this documentation URL see https://bleach.readthedocs.io/en/latest/clean.html#allowed-tags-tags
        # This lets all plaintext through.
        allowed_tags = bleach.sanitizer.ALLOWED_TAGS | {'img'}
        allowed_attributes = dict(bleach.sanitizer.ALLOWED_ATTRIBUTES, **{'img': ['src', 'alt']})
        sanitized_comment = bleach.clean(self.score_comment, tags=allowed_tags, attributes=allowed_attributes)

        if snapshot is None:
            snapshot = self._get_branch_snapshot()
        resolved = snapshot.resolved
        lti_consumer = snapshot.consumer

        launch_url = self._get_lti_launch_url(lti_consumer, resolved.version)
        lti_block_launch_handler = self._get_lti_block_launch_handler(snapshot)
        lti_1p3_launch_url = self._get_lti_1p3_launch_url(lti_consumer, resolved.version)
        presentation = self._get_presentation_settings(resolved)

        # The values of ask_to_send_username, ask_to_send_full_name, and ask_to_send_email should only apply if PII
        # sharing is enabled.
        pii_sharing_enabled = self.get_pii_sharing_enabled(resolved)
        share_username, share_full_name, share_email = self._get_pii_sharing_selections(resolved)

        return {
            'launch_url': launch_url.strip(),
            'lti_1p3_launch_url': lti_1p3_launch_url,
            'element_id': self.scope_ids.usage_id.html_id(),
            'element_class': getattr(self, 'category', ''),
            'launch_target': presentation['launch_target'],
            'display_name': presentation['display_name'],
            'form_url': lti_block_launch_handler,
            'hide_launch': presentation['hide_launch'],
            'has_score': presentation['has_score'],
            'weight': presentation['weight'],
            'module_score': self.module_score,
            'comment': sanitized_comment,
            'description': self.description,
            'ask_to_send_username': share_username if pii_sharing_enabled else False,
            'ask_to_send_full_name': share_full_name if pii_sharing_enabled else False,
            'ask_to_send_email': share_email if pii_sharing_enabled else False,
            'button_text': presentation['button_text'],
            'inline_height': presentation['inline_height'],
            'modal_vertical_offset': self._get_modal_position_offset(presentation['modal_height']),
            'modal_horizontal_offset': self._get_modal_position_offset(presentation['modal_width']),
            'modal_width': presentation['modal_width'],
            'accept_grades_past_due': presentation['accept_grades_past_due'],
            'lti_version': resolved.version,
        }

    def _get_modal_position_offset(self, viewport_percentage):
        """
        Returns the css position offset to apply to the modal window
        element when launch_target is modal. This enables us to position
        the modal window as a percentage of the viewport dimensions.

        Arguments:
            viewport_percentage (int): The percentage of the viewport that the modal should occupy

        Returns:
            float: The css position offset to apply to the modal window
        """
        if not viewport_percentage:
            viewport_percentage = 80        # set to default value in case viewport_percentage is None
        return (100 - viewport_percentage) / 2

    def get_outcome_service_url(self, service_name="grade_handler"):
        """
        This function is called by get_course_lti_endpoints when using LTI result service to
        discover the LTI result endpoints.
        """

        # using string as mapped value instead of attributes to avoid unnecessary calls as both urls
        # are @property.
        mapping = {
            'grade_handler': 'outcome_service_url',
            'lti_2_0_result_rest_handler': 'result_service_url'
        }
        return getattr(self, mapping[service_name])

    @classmethod
    def parse_xml(cls, node, runtime, keys):
        """Read the legacy reference only when the canonical attribute is absent."""
        node = deepcopy(node)
        legacy_reference = node.attrib.pop("lti_1p3_passport_id", None)
        if "reusable_configuration_id" not in node.attrib and legacy_reference is not None:
            node.set("reusable_configuration_id", legacy_reference)
        return super().parse_xml(node, runtime, keys)

    def _add_field(self, node, field_name, field):
        """Write the canonical reference and drop the legacy UUID and key material.

        A stored canonical value wins, blank included; otherwise a stored legacy marker
        supplies the selection under the canonical attribute name. Neither the stored
        content nor the legacy field is rewritten.
        """
        if field_name == "lti_1p3_passport_id":
            self._export_legacy_reference(node)
            return
        if field_name == "lti_1p3_tool_public_key":
            return
        super()._add_field(node, field_name, field)

    def _export_legacy_reference(self, node):
        """Write a stored legacy reference as the canonical attribute unless one is stored.

        This mirrors parse_xml: the canonical attribute decides, and the legacy one only
        fills in for content that has not been converted. No field is assigned.
        """
        canonical = declared_field(self, "reusable_configuration_id")
        if canonical.is_set_on(self):
            return
        legacy_reference = read_authored(self, "lti_1p3_passport_id")
        node.set("reusable_configuration_id", canonical.to_string(legacy_reference))

    def index_dictionary(self):
        """
        Return dictionary prepared with module content and type for indexing.
        """
        # return key/value fields in a Python dict object
        # values may be numeric / string or dict
        # default implementation is an empty dict
        xblock_body = super().index_dictionary()

        index_body = {
            "display_name": self.display_name,
            "description": self.description,
        }

        if "content" in xblock_body:
            xblock_body["content"].update(index_body)
        else:
            xblock_body["content"] = index_body

        xblock_body["content_type"] = "LTI Consumer"

        return xblock_body

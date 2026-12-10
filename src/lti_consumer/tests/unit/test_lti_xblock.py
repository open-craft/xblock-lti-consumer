"""
Unit tests for LtiConsumerXBlock
"""
import gettext
import json
import logging
import string
from datetime import timedelta
from itertools import product
from unittest.mock import Mock, PropertyMock, patch

import ddt
import jwt
from Cryptodome.PublicKey import RSA
from django.conf import settings as dj_settings
from django.db import connection
from django.http import Http404
from django.test import override_settings
from django.test.testcases import TestCase
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from jwt.api_jwk import PyJWK, PyJWKSet
from xblock.validation import Validation

from lti_consumer import published_branch
from lti_consumer.api import config_id_for_block
from lti_consumer.fields import read_authored
from lti_consumer.data import Lti1p3LaunchData
from lti_consumer.lti_1p1.consumer import LtiConsumer1p1
from lti_consumer.exceptions import LtiError
from lti_consumer.lti_1p3.consumer import LtiAdvantageConsumer
from lti_consumer.lti_1p3.tests.utils import create_jwt
from lti_consumer.lti_xblock import (
    LTI_1P3_LAUNCH_UNAVAILABLE,
    LtiConsumerXBlock,
    parse_handler_suffix,
    valid_config_type_values,
)
from lti_consumer.resolver import resolve
from lti_consumer.models import LtiAgsLineItem, LtiConfiguration, ReusableLtiConfiguration
from lti_consumer.tests import test_utils
from lti_consumer.tests.test_utils import (
    FAKE_USER_ID,
    TestBaseWithPatch,
    get_mock_lti_configuration,
    make_jwt_request,
    make_reusable_configuration,
    make_request,
    make_xblock,
)
from lti_consumer.utils import resolve_custom_parameter_template

HTML_PROBLEM_PROGRESS = '<div class="problem-progress">'
HTML_ERROR_MESSAGE = '<h3 class="error_message">'
HTML_LAUNCH_MODAL_BUTTON = 'btn-lti-modal'
HTML_LAUNCH_NEW_WINDOW_BUTTON = 'btn-lti-new-window'
HTML_IFRAME = '<iframe'
STUDIO_CUSTOM_PARAMETER_ERROR = 'Custom Parameters should be strings in "x=y" format.'
DEEP_LINKING_CONFIGURE_LINK = 'Deep Linking Launch - Configure tool'

TOOL_LAUNCH_URL = 'http://tool.example/launch'
TOOL_1P1_LAUNCH_URL = 'http://tool.example/1p1'


def make_registration_fields(**overrides):
    """Return the registration fields a launchable placement needs, with test overrides.

    The registration owns every default, so a test that wants an incomplete or inactive
    registration passes its own value rather than editing a shared fixture.
    """
    fields = {
        'lti_1p3_launch_url': TOOL_LAUNCH_URL,
        'lti_1p3_oidc_url': 'http://tool.example/oidc',
        'lti_1p1_launch_url': TOOL_1P1_LAUNCH_URL,
        'lti_1p1_client_key': 'test-key',
        'lti_1p1_client_secret': 'test-secret',
    }
    fields.update(overrides)
    return fields


def make_bound_placement(block, version=ReusableLtiConfiguration.LTI_1P3, **registration_overrides):
    """Select one registration on the block and create the placement row it serves.

    Runtime reads never provision: the publishing path creates the service row and the
    block's selection, so every launch, presentation, preview and callback test starts
    from both instead of expecting a read to write them.
    """
    configuration = make_reusable_configuration(
        version=version,
        **make_registration_fields(**registration_overrides),
    )
    block.reusable_configuration_id = str(configuration.passport_id)
    block.save()
    LtiConfiguration.objects.filter(location=block.scope_ids.usage_id).delete()
    placement = LtiConfiguration.objects.create(
        location=block.scope_ids.usage_id,
        # The placement column is required by the retained schema; runtime reads take the
        # version from the registration, never from this column.
        version=version or LtiConfiguration.LTI_1P1,
        config_store=LtiConfiguration.CONFIG_ON_XBLOCK,
        reusable_configuration=configuration,
    )
    return placement, configuration


class TestLtiConsumerXBlock(TestBaseWithPatch):
    """
    Unit tests for LtiConsumerXBlock.max_score()
    """

    def setUp(self):
        super().setUp()
        self.xblock_attributes = {
            'launch_url': 'http://www.example.com',
        }
        self.xblock = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)

        # Patch calls to LMS event tracking
        self._mock_emit_track_event = Mock()
        track_event_patcher = patch(
            'lti_consumer.track.get_event_tracker',
            return_value=Mock(emit=self._mock_emit_track_event),
        )
        self.addCleanup(track_event_patcher.stop)
        track_event_patcher.start()

        # Patch calls to lms/openedx compatibility layer
        compat_patcher = patch("lti_consumer.lti_xblock.compat")
        self.addCleanup(compat_patcher.stop)
        self.compat = compat_patcher.start()
        # The published branch serves the same authored launch inputs by default, so a
        # rendered block is launchable unless a test says the branches differ.
        self.compat.load_published_xblock.side_effect = lambda usage_key: self.xblock

        published_patcher = patch('lti_consumer.plugin.compat.load_published_xblock')
        self.addCleanup(published_patcher.stop)
        self._published_block_patch = published_patcher.start()
        self._published_block_patch.return_value = self.xblock
        course = Mock(name="course")
        course.display_name_with_default = "course_display_name"
        course.display_org_with_default = "course_display_org"
        self.compat.get_course_by_id.return_value = course
        self.compat.get_user_role.return_value = "student"
        self.compat.get_external_id_for_user.return_value = "12345"
        self.compat.get_user_course_forum_role.return_value = None

    def bind_placement(self, version=ReusableLtiConfiguration.LTI_1P3, **registration_overrides):
        """Select a registration on this block and create the placement row it serves."""
        return make_bound_placement(self.xblock, version, **registration_overrides)


class TestGetEffectiveLtiVersion(TestLtiConsumerXBlock):
    """
    Tests for LtiConsumerXBlock.get_resolved_lti_version().
    """

    def test_returns_external_version_key_when_external(self):
        """
        When config_type is external and external config has a "version"
        key, that version takes priority over self.lti_version.
        """
        self.xblock.config_type = "external"
        self.xblock.external_config = "test-plugin:test-id"
        self.xblock.lti_version = "lti_1p1"

        with patch("lti_consumer.models.get_external_config_from_filter") as mock_filter:
            mock_filter.return_value = {"version": "lti_1p3"}
            self.assertEqual(self.xblock.get_resolved_lti_version(), "lti_1p3")
            # An authoring read keeps the course context Studio has always passed.
            mock_filter.assert_called_once_with(
                {"course_key": self.xblock.scope_ids.usage_id.context_key},
                "test-plugin:test-id",
            )

    def test_falls_back_to_the_authored_version_when_the_provider_omits_one(self):
        """
        An external configuration without a "version" key leaves the block's lti_version.

        That authored value is the fallback the runtime dispatches with, so Studio and the
        built tool report the same version.
        """
        self.xblock.config_type = "external"
        self.xblock.external_config = "test-plugin:test-id"
        self.xblock.lti_version = "lti_1p1"

        with patch("lti_consumer.models.get_external_config_from_filter") as mock_filter:
            mock_filter.return_value = {"lti_1p3_client_id": "test"}
            self.assertEqual(self.xblock.get_resolved_lti_version(), "lti_1p1")

    def test_a_provider_that_cannot_be_read_falls_back_to_the_authored_version(self):
        """
        A provider lookup failure reports the authored version instead of raising.

        The build that needs the provider still fails closed on its own read.
        """
        self.xblock.config_type = "external"
        self.xblock.external_config = "test-plugin:test-id"
        self.xblock.lti_version = "lti_1p1"

        with patch("lti_consumer.models.get_external_config_from_filter") as mock_filter:
            mock_filter.side_effect = Exception("Filter service unavailable")
            self.assertEqual(self.xblock.get_resolved_lti_version(), "lti_1p1")

    def test_returns_the_selected_registration_version(self):
        """
        A reusable placement takes its version from the selected registration, even when
        the block stores a different value.
        """
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P3)
        self.xblock.lti_version = "lti_1p1"

        self.assertEqual(self.xblock.get_resolved_lti_version(), "lti_1p3")

    def test_returns_none_when_no_registration_is_selected(self):
        """
        An authoring surface gets no version for an unbound placement instead of the
        block's own stored lti_version.
        """
        self.xblock.lti_version = "lti_1p3"

        self.assertIsNone(self.xblock.get_resolved_lti_version())


class TestResolveExternalConfigVersion(TestLtiConsumerXBlock):
    """
    Tests for LtiConsumerXBlock.resolve_external_config_version().
    """

    def _call_handler(self, config_id):
        """Helper: build a JSON POST request, call handler, parse JSON body."""
        body = json.dumps({'config_id': config_id}) if config_id is not None else '{}'
        request = make_request(body, 'POST')
        response = self.xblock.resolve_external_config_version(request)
        return json.loads(response.body)  # pylint: disable=no-member

    def test_returns_version_for_known_config(self):
        """Returns version when config ID exists and has a version key."""
        with patch('lti_consumer.lti_xblock.get_external_config_from_filter') as mock_filter:
            mock_filter.return_value = {'version': 'lti_1p3'}
            result = self._call_handler('test-plugin:test-id')
            self.assertEqual(result, {'found': True, 'version': 'lti_1p3'})

    def test_returns_no_version_for_empty_config_id(self):
        """Returns found=False when config_id is empty; does not call filter."""
        with patch('lti_consumer.lti_xblock.get_external_config_from_filter') as mock_filter:
            result = self._call_handler('')
            self.assertEqual(result, {'found': False, 'version': None})
            mock_filter.assert_not_called()

    def test_graceful_on_filter_exception(self):
        """
        When get_external_config_from_filter raises, handler returns
        {'found': False, 'version': None} instead of 500.
        """
        with patch('lti_consumer.lti_xblock.get_external_config_from_filter') as mock_filter:
            mock_filter.side_effect = Exception("Filter service unavailable")
            result = self._call_handler('test-plugin:test-id')
            self.assertEqual(result, {'found': False, 'version': None})
            mock_filter.assert_called_once()


class TestIndexibility(TestCase):
    """
    Test indexibility of Lti Consumer XBlock
    """
    def setUp(self):
        super().setUp()
        self.xblock_attributes = {
            'launch_url': 'http://www.example.com',
            'display_name': 'Example LTI Consumer Application',
            'description': 'An example application to demonstrate LTI Consumer'
        }
        self.xblock = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)

    def test_indexibility(self):
        self.assertEqual(
            self.xblock.index_dictionary(),
            {
                'content_type': 'LTI Consumer',
                'content': {
                    'display_name': 'Example LTI Consumer Application',
                    'description': 'An example application to demonstrate LTI Consumer'
                }
            }
        )


@ddt.ddt
class TestProperties(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock properties
    """
    def test_descriptor(self):
        """
        Test `descriptor` returns the XBLock object
        """
        self.assertEqual(self.xblock.descriptor, self.xblock)

    def test_workbench_scenarios(self):
        """
        Basic tests that `workbench_scenarios()` returns a well formed scenario.
        """
        scenarios = self.xblock.workbench_scenarios()
        assert isinstance(scenarios, list)
        assert len(scenarios) == 1, 'Keep it to a single scenario with multiple squences.'

        scenario = scenarios[0]
        assert scenario[0] == 'LTI Consumer XBlock'
        assert '<lti_consumer' in scenario[1]

    def test_settings(self):
        """
        Test that the XBlock is using the SettingsService correctly.
        """
        sample_settings_bucket = {
            'parameter_processors': [],
        }

        self.xblock.runtime.service = Mock(
            return_value=Mock(
                get_settings_bucket=Mock(return_value=sample_settings_bucket)
            )
        )

        assert self.xblock.get_settings() == sample_settings_bucket

    def test_settings_without_service(self):
        """
        Test that the XBlock can work without the SettingsService.
        """
        self.xblock.runtime.service = Mock(return_value=None)
        assert self.xblock.get_settings() == {}

    def test_context_id(self):
        """
        Test `context_id` returns unicode course id
        """
        self.assertEqual(self.xblock.context_id, str(self.xblock.scope_ids.usage_id.context_key))

    @ddt.data(
        # Whitespace around a real key and value is accepted.
        (['x=y'], None),
        ([' x x = y y '], None),
        ([' x = = y = z '], None),
        (['mode=practice'], None),
        (['a=b=c'], None),
        (['x=y', ' x x = y y ', ' x = = y = z ', 'mode=practice', 'a=b=c'], None),
        # Missing keys or values are rejected, including whitespace-only and non-string entries.
        (['x'], STUDIO_CUSTOM_PARAMETER_ERROR),
        (['x='], STUDIO_CUSTOM_PARAMETER_ERROR),
        (['=y'], STUDIO_CUSTOM_PARAMETER_ERROR),
        (['key='], STUDIO_CUSTOM_PARAMETER_ERROR),
        (['x= '], STUDIO_CUSTOM_PARAMETER_ERROR),
        ([' =y'], STUDIO_CUSTOM_PARAMETER_ERROR),
        ([' = '], STUDIO_CUSTOM_PARAMETER_ERROR),
        ([1], STUDIO_CUSTOM_PARAMETER_ERROR),
        (['x', 'x=', '=y'], STUDIO_CUSTOM_PARAMETER_ERROR),
        (['x=y', 'x= '], STUDIO_CUSTOM_PARAMETER_ERROR),
    )
    @ddt.unpack
    def test_validate_custom_parameters(self, custom_parameters, expected_error):
        """
        Test custom parameters accept key=value strings and reject malformed entries.
        """
        self.xblock.custom_parameters = custom_parameters
        i18n = Mock()
        i18n.ugettext = lambda text: text
        self.xblock.runtime.service.side_effect = lambda block, name: i18n

        messages = [message.text for message in self.xblock.validate().messages]

        self.assertEqual(messages, [] if expected_error is None else [expected_error])

    @patch('lti_consumer.lti_xblock.ValidationMessage')
    @patch.object(Validation, 'add')
    def test_validate_with_empty_custom_parameters(self, add_mock, mock_validation_message):
        """
        Test if custom_parameters is not a list, a validation error is added
        """
        mock_validation_message.ERROR.return_value = 'error'
        self.xblock.custom_parameters = ''

        self.xblock.validate()

        add_mock.assert_called_once_with(
            mock_validation_message('error', 'Custom Parameters must be a list'),
        )

    def test_validate_external_config_with_external_config_type(self):
        """Test external config ID with external config type."""
        slug = f'{string.digits}{string.ascii_letters}_-'
        self.xblock.config_type = 'external'
        self.xblock.external_config = f'{slug}:{slug}'

        validation = self.xblock.validate()

        self.assertEqual(validation.messages, [])

    @ddt.data('new', 'database')
    def test_validate_external_config_without_external_config_type(
        self,
        config_type,
    ):
        """Test with external config ID without using an external config type."""
        self.xblock.config_type = config_type
        self.xblock.external_config = None

        validation = self.xblock.validate()

        self.assertEqual(validation.messages, [])

    @patch('lti_consumer.lti_xblock.ValidationMessage')
    @patch.object(Validation, 'add')
    def test_validate_empty_external_config_with_external_config_type(
        self,
        add_mock,
        mock_validation_message,
    ):
        """Test with empty external config ID using an external config type."""
        mock_validation_message.ERROR.return_value = 'error'
        self.xblock.config_type = 'external'
        self.xblock.external_config = None

        self.xblock.validate()

        add_mock.assert_called_once_with(
            mock_validation_message(
                'error',
                'Reusable configuration ID must be set when using external config (Example: "x:y").',
            ),
        )

    @ddt.data('apptest', 'app:', ':test', 'app::test', f'{string.punctuation}:{string.punctuation}')
    @patch('lti_consumer.lti_xblock.ValidationMessage')
    @patch.object(Validation, 'add')
    def test_validate_invalid_external_config_with_external_config_type(
        self,
        external_id,
        add_mock,
        mock_validation_message,
    ):
        """Test with invalid external config ID using an external config type."""
        mock_validation_message.ERROR.return_value = 'error'
        self.xblock.config_type = 'external'
        self.xblock.external_config = external_id

        self.xblock.validate()

        add_mock.assert_called_once_with(
            mock_validation_message(
                'error',
                'Reusable configuration ID must be set when using external config (Example: "x:y").',
            ),
        )

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.course')
    def test_validate_lti_id(self, mock_course):
        """
        Test `lti_id` returns a warning if it's not set as an LTI passport in the course.
        Only applies when config_type is "new" and lti_version is "lti_1p1".
        """
        self.xblock.config_type = "new"
        self.xblock.lti_version = "lti_1p1"
        valid_provider = 'lti_provider'
        self.xblock.lti_id = valid_provider
        type(mock_course).lti_passports = PropertyMock(return_value=[f"{valid_provider}:key:secret"])
        validation = self.xblock.validate()
        self.assertTrue(validation.empty)
        # Now set lti_id to something invalid:
        self.xblock.lti_id = "nonexistent"
        validation = self.xblock.validate()
        self.assertFalse(validation.empty)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.course')
    @ddt.data('external', 'database')
    def test_validate_lti_id_non_new_config(self, config_type, mock_course):
        """
        Non-'new' config types (external, database) should not trigger
        LTI passport warning even when lti_version=lti_1p1 and lti_id
        is invalid.
        """
        self.xblock.config_type = config_type
        self.xblock.lti_version = "lti_1p1"
        self.xblock.external_config = "test:x" if config_type == "external" else None
        self.xblock.lti_id = "nonexistent"
        type(mock_course).lti_passports = PropertyMock(return_value=["valid:key:secret"])
        validation = self.xblock.validate()
        self.assertTrue(validation.empty, f"{config_type} config should not produce LTI passport warning")

    def test_role(self):
        """
        Test `role` returns the correct LTI role string
        """
        fake_user = Mock()
        fake_user.opt_attrs = {
            'edx-platform.user_role': 'student',
            'edx-platform.is_authenticated': True,
        }
        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.assertEqual(self.xblock.role, 'student')

        fake_user.opt_attrs = {
            'edx-platform.user_role': 'guest',
            'edx-platform.is_authenticated': True,
        }
        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.assertEqual(self.xblock.role, 'guest')

        fake_user.opt_attrs = {
            'edx-platform.user_role': 'staff',
            'edx-platform.is_authenticated': True,
        }
        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.assertEqual(self.xblock.role, 'staff')

        fake_user.opt_attrs = {
            'edx-platform.user_role': 'instructor',
            'edx-platform.is_authenticated': True,
        }
        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.assertEqual(self.xblock.role, 'instructor')

        fake_user.opt_attrs = {
            'edx-platform.user_role': 'student',
            'edx-platform.is_authenticated': False,
        }
        with self.assertRaises(LtiError):
            _ = self.xblock.role

    @ddt.data(
        ('student', False, None, 'student'),
        ('guest', False, 'Community TA', 'Community TA'),
        ('student', False, 'Group Moderator', 'Group Moderator'),
        ('student', True, 'Group Moderator', 'global_staff'),
        ('staff', False, 'Community TA', 'staff'),
        ('limited_staff', False, 'Group Moderator', 'limited_staff'),
        ('instructor', False, 'Community TA', 'instructor'),
    )
    @ddt.unpack
    def test_get_lti_1p3_user_role(self, base_role, user_is_staff, forum_role, expected_role):
        """
        Test effective LTI 1.3 role includes global staff and supported forum roles.
        """
        fake_user = Mock()
        fake_user.opt_attrs = {
            'edx-platform.user_id': FAKE_USER_ID,
            'edx-platform.user_role': base_role,
            'edx-platform.user_is_staff': user_is_staff,
            'edx-platform.is_authenticated': True,
        }
        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.compat.get_user_course_forum_role.return_value = forum_role

        # pylint: disable=protected-access
        self.assertEqual(self.xblock._get_lti_1p3_user_role(), expected_role)

        if base_role in {'staff', 'instructor', 'limited_staff'} or user_is_staff:
            self.compat.get_user_course_forum_role.assert_not_called()
        else:
            self.compat.get_user_course_forum_role.assert_called_once_with(
                FAKE_USER_ID,
                self.xblock.scope_ids.usage_id.context_key,
            )

        self.compat.get_user_course_forum_role.reset_mock()

    def test_user_is_staff(self):
        """
        Test `user_is_staff` returns the correct status from the user service
        """
        fake_user = Mock()
        fake_user.opt_attrs = {
            'edx-platform.user_is_staff': True,
            'edx-platform.is_authenticated': True,
        }
        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.assertTrue(self.xblock.user_is_staff)

        fake_user.opt_attrs = {
            'edx-platform.user_is_staff': False,
            'edx-platform.is_authenticated': True,
        }
        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.assertFalse(self.xblock.user_is_staff)

        fake_user.opt_attrs = {
            'edx-platform.is_authenticated': True,
        }
        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.assertFalse(self.xblock.user_is_staff)

        fake_user.opt_attrs = {}
        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.assertFalse(self.xblock.user_is_staff)

    def test_course(self):
        """
        Test `course` calls compat.get_course_by_id
        """
        self.compat.get_course_by_id.return_value = None
        course = self.xblock.course

        self.assertTrue(self.compat.get_course_by_id.called)
        self.assertIsNone(course)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.course')
    def test_lti_provider_key_secret(self, mock_course):
        """
        Test `lti_provider_key_secret` returns correct key and secret
        """
        provider = 'lti_provider'
        key = 'test'
        secret = 'secret'
        self.xblock.lti_id = provider
        type(mock_course).lti_passports = PropertyMock(return_value=[f"{provider}:{key}:{secret}"])
        lti_provider_key, lti_provider_secret = self.xblock.lti_provider_key_secret

        self.assertEqual(lti_provider_key, key)
        self.assertEqual(lti_provider_secret, secret)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.course')
    def test_lti_provider_key_with_extra_colons(self, mock_course):
        """
        Test `lti_provider_key` returns correct key and secret, even if key has more colons.
        """
        provider = 'lti_provider'
        key = '1:10:test'
        secret = 'secret'
        self.xblock.lti_id = provider
        type(mock_course).lti_passports = PropertyMock(return_value=[f"{provider}:{key}:{secret}"])
        lti_provider_key, lti_provider_secret = self.xblock.lti_provider_key_secret

        self.assertEqual(lti_provider_key, key)
        self.assertEqual(lti_provider_secret, secret)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.course')
    def test_lti_provider_key_secret_not_found(self, mock_course):
        """
        Test `lti_provider_key_secret` returns correct key and secret
        """
        provider = 'lti_provider'
        key = 'test'
        secret = 'secret'
        self.xblock.lti_id = 'wrong_provider'
        type(mock_course).lti_passports = PropertyMock(return_value=[f"{provider}:{key}:{secret}"])
        lti_provider_key, lti_provider_secret = self.xblock.lti_provider_key_secret

        self.assertEqual(lti_provider_key, '')
        self.assertEqual(lti_provider_secret, '')

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.course')
    def test_lti_provider_key_secret_corrupt_lti_passport(self, mock_course):
        """
        Test `lti_provider_key_secret` when a corrupt lti_passport is encountered
        """
        provider = 'lti_provider'
        key = 'test'
        secret = 'secret'
        self.xblock.lti_id = provider
        type(mock_course).lti_passports = PropertyMock(return_value=[f"{provider}{key}{secret}"])

        with self.assertRaises(LtiError):
            _, _ = self.xblock.lti_provider_key_secret

    def test_user_id(self):
        """
        Test `user_id` returns the user_id string
        """
        fake_user = Mock()
        fake_user.opt_attrs = {
            'edx-platform.user_id': FAKE_USER_ID
        }

        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.assertEqual(self.xblock.lms_user_id, FAKE_USER_ID)

    def test_user_id_none(self):
        """
        Test `user_id` raises LtiError when the user id cannot be returned
        """
        fake_user = Mock()
        fake_user.opt_attrs = {
            'edx-platform.anonymous_user_id': None
        }

        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)

        with self.assertRaises(LtiError):
            __ = self.xblock.lms_user_id

    def test_external_user_id(self):
        """
        Test `external_user_id` returns the correct external user ID.
        """
        external_user_id = "external_user_id"
        self.xblock.runtime.service(self, 'user').get_external_user_id = Mock(return_value=external_user_id)
        self.assertEqual(self.xblock.external_user_id, external_user_id)

    def test_external_user_id_none(self):
        """
        Test `external_user_id` raises LtiError when the external user ID cannot be returned.
        """
        self.xblock.runtime.service(self, 'user').get_external_user_id = Mock(return_value=None)
        with self.assertRaises(LtiError):
            __ = self.xblock.external_user_id

    @override_settings(LMS_BASE="edx.org")
    def test_resource_link_id(self):
        """
        Test `resource_link_id` returns appropriate string
        """
        self.assertEqual(
            self.xblock.resource_link_id,
            str(self.xblock.scope_ids.usage_id),
        )

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.context_id')
    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.resource_link_id')
    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.get_lti_1p1_user_id')
    def test_lis_result_sourcedid(self, mock_get_external_user_id, mock_resource_link_id, mock_context_id):
        """
        Test `lis_result_sourcedid` returns appropriate string
        """
        mock_resource_link_id.__get__ = Mock(return_value='resource_link_id')
        mock_context_id.__get__ = Mock(return_value='context_id')
        mock_get_external_user_id.return_value = FAKE_USER_ID

        self.assertEqual(self.xblock.lis_result_sourcedid, f"context_id:resource_link_id:{FAKE_USER_ID}")

    def test_outcome_service_url(self):
        """
        Test `outcome_service_url` calls `runtime.handler_url` with thirdparty kwarg
        """
        handler_url = 'http://localhost:8005/outcome_service_handler'
        self.xblock.runtime.handler_url = Mock(return_value=f"{handler_url}/?")
        url = self.xblock.outcome_service_url

        self.xblock.runtime.handler_url.assert_called_with(self.xblock, 'outcome_service_handler', thirdparty=True)
        self.assertEqual(url, handler_url)

    def test_result_service_url(self):
        """
        Test `result_service_url` calls `runtime.handler_url` with thirdparty kwarg
        """
        handler_url = 'http://localhost:8005/result_service_handler'
        self.xblock.runtime.handler_url = Mock(return_value=f"{handler_url}/?")
        url = self.xblock.result_service_url

        self.xblock.runtime.handler_url.assert_called_with(self.xblock, 'result_service_handler', thirdparty=True)
        self.assertEqual(url, handler_url)

    def test_prefixed_custom_parameters(self):
        """
        Test `prefixed_custom_parameters` appropriately prefixes the configured custom params
        """
        now = timezone.now()
        one_day = timedelta(days=1)
        self.xblock.due = now
        self.xblock.graceperiod = one_day

        self.xblock.custom_parameters = ['param_1=true', 'param_2 = false', 'lti_version=1.1']

        expected_params = {
            'custom_component_display_name': self.xblock.display_name,
            'custom_component_due_date': now.strftime('%Y-%m-%d %H:%M:%S'),
            'custom_component_graceperiod': str(one_day.total_seconds()),
            'custom_param_1': 'true',
            'custom_param_2': 'false',
            'lti_version': '1.1'
        }

        params = self.xblock.prefixed_custom_parameters

        self.assertEqual(params, expected_params)

    @patch('lti_consumer.lti_xblock.resolve_custom_parameter_template')
    def test_templated_custom_parameters(self, mock_resolve_custom_parameter_template):
        """
        Test `prefixed_custom_parameters` when a custom parameter with templated value has been provided.
        """
        now = timezone.now()
        one_day = timedelta(days=1)
        self.xblock.due = now
        self.xblock.graceperiod = one_day
        self.xblock.custom_parameters = ['dynamic_param_1=${template_value}', 'param_2=false']
        mock_resolve_custom_parameter_template.return_value = 'resolved_template_value'
        expected_params = {
            'custom_component_display_name': self.xblock.display_name,
            'custom_component_due_date': now.strftime('%Y-%m-%d %H:%M:%S'),
            'custom_component_graceperiod': str(one_day.total_seconds()),
            'custom_dynamic_param_1': 'resolved_template_value',
            'custom_param_2': 'false',
        }

        params = self.xblock.prefixed_custom_parameters

        self.assertEqual(params, expected_params)
        mock_resolve_custom_parameter_template.assert_called_once_with(self.xblock, '${template_value}')

    def test_invalid_custom_parameter(self):
        """
        Test `prefixed_custom_parameters` when a custom parameter has been configured with the wrong format
        """
        self.xblock.custom_parameters = ['param_1=true', 'param_2=false', 'lti_version1.1']

        with self.assertRaises(LtiError):
            __ = self.xblock.prefixed_custom_parameters

    def test_is_past_due_no_due_date(self):
        """
        Test `is_past_due` is False when there is no due date
        """
        self.xblock.due = None
        self.xblock.graceperiod = timedelta(days=1)

        self.assertFalse(self.xblock.is_past_due())

    def test_is_past_due_with_graceperiod(self):
        """
        Test `is_past_due` when a graceperiod has been defined
        """
        now = timezone.now()
        self.xblock.graceperiod = timedelta(days=1)

        self.xblock.due = now
        self.assertFalse(self.xblock.is_past_due())

        self.xblock.due = now - timedelta(days=2)
        self.assertTrue(self.xblock.is_past_due())

    def test_is_past_due_no_graceperiod(self):
        """
        Test `is_past_due` when no graceperiod has been defined
        """
        now = timezone.now()
        self.xblock.graceperiod = None

        self.xblock.due = now - timedelta(days=1)
        self.assertTrue(self.xblock.is_past_due())

        self.xblock.due = now + timedelta(days=1)
        self.assertFalse(self.xblock.is_past_due())

    def test_is_past_due_timezone_now_called(self):
        """
        Test `is_past_due` calls django.utils.timezone.now to get current datetime
        """
        now = timezone.now()
        self.xblock.graceperiod = None
        self.xblock.due = now
        with patch('lti_consumer.lti_xblock.timezone.now', wraps=timezone.now) as mock_timezone_now:
            __ = self.xblock.is_past_due()
            self.assertTrue(mock_timezone_now.called)


@ddt.ddt
class TestEditableFields(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock.editable_fields
    """

    def setUp(self):
        super().setUp()
        self.mock_filter_enabled_patcher = patch("lti_consumer.lti_xblock.external_config_filter_enabled")
        self.mock_database_config_enabled_patcher = patch("lti_consumer.lti_xblock.database_config_enabled")
        self.mock_filter_enabled = self.mock_filter_enabled_patcher.start()
        self.mock_database_config_enabled = self.mock_database_config_enabled_patcher.start()

    def tearDown(self):
        self.mock_filter_enabled_patcher.stop()
        self.mock_database_config_enabled_patcher.stop()
        super().tearDown()

    def are_fields_editable(self, fields):
        """
        Returns whether the fields passed in as an argument, are editable.

        Arguments:
            fields (list): list containing LTI Consumer XBlock's field names.
        """
        return all(field in self.xblock.editable_fields for field in fields)

    def test_editable_fields_with_no_config(self):
        """
        Test that LTI XBlock's fields (i.e. 'ask_to_send_username', 'ask_to_send_full_name', and 'ask_to_send_email')
        are editable when lti-configuration service is not provided.
        """
        self.xblock.runtime.service.return_value = None
        # Assert that 'ask_to_send_username', 'ask_to_send_full_name', and 'ask_to_send_email' are editable.
        self.assertTrue(
            self.are_fields_editable(fields=['ask_to_send_username', 'ask_to_send_full_name', 'ask_to_send_email'])
        )

    def test_editable_fields_when_editing_allowed(self):
        """
        Test that LTI XBlock's fields (i.e. 'ask_to_send_username', 'ask_to_send_full_name', and 'ask_to_send_email')
        are editable when this XBlock is configured to allow it.
        """
        # this XBlock is configured to allow editing of LTI fields
        self.xblock.runtime.service.return_value = get_mock_lti_configuration(editable=True)
        # Assert that 'ask_to_send_username', 'ask_to_send_full_name', and 'ask_to_send_email' are editable.
        self.assertTrue(
            self.are_fields_editable(fields=['ask_to_send_username', 'ask_to_send_full_name', 'ask_to_send_email'])
        )

    def test_editable_fields_when_editing_not_allowed(self):
        """
        Test that LTI XBlock's fields (i.e. 'ask_to_send_username', 'ask_to_send_full_name', and 'ask_to_send_email')
        are not editable when this XBlock is configured to not to allow it.
        """
        # this XBlock is configured to not to allow editing of LTI fields
        self.xblock.runtime.service.return_value = get_mock_lti_configuration(editable=False)
        # Assert that 'ask_to_send_username', 'ask_to_send_full_name', and 'ask_to_send_email' are not editable.
        self.assertFalse(
            self.are_fields_editable(fields=['ask_to_send_username', 'ask_to_send_full_name', 'ask_to_send_email'])
        )

    def test_a_reusable_placement_hides_the_controls_its_registration_owns(self):
        """A reusable placement's registration decides these, so the block copies are hidden."""
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P3)
        self.xblock.runtime.service.return_value = None

        with patch('lti_consumer.api.get_lti_pii_sharing_state_for_course', return_value=True):
            self.assertFalse(self.are_fields_editable(fields=[
                'lti_version',
                'lti_1p3_launch_url', 'lti_1p3_redirect_uris', 'lti_1p3_oidc_url',
                'lti_1p3_tool_key_mode', 'lti_1p3_tool_keyset_url', 'lti_1p3_tool_public_key',
                'lti_1p3_enable_nrps',
                'lti_advantage_deep_linking_enabled', 'lti_advantage_deep_linking_launch_url',
                'lti_advantage_ags_mode',
                'launch_url',
                'custom_parameters', 'launch_target', 'button_text', 'inline_height',
                'modal_height', 'modal_width', 'has_score', 'weight', 'hide_launch',
                'accept_grades_past_due', 'enable_processors',
                'ask_to_send_username', 'ask_to_send_full_name', 'ask_to_send_email',
            ]))
            # The fields the block itself still owns stay editable.
            self.assertTrue(self.are_fields_editable(fields=['display_name', 'description', 'lti_id']))

    def test_an_external_placement_keeps_the_controls_it_authors(self):
        """External mode authors these settings on the block, so none of them is hidden."""
        self.xblock.config_type = 'external'
        self.xblock.runtime.service.return_value = None

        self.assertTrue(self.are_fields_editable(fields=[
            'lti_1p3_launch_url', 'custom_parameters', 'has_score', 'weight', 'ask_to_send_username',
        ]))

    def test_a_block_with_no_selection_keeps_the_controls(self):
        """Nothing is hidden until a registration is selected: the picker is later work."""
        self.xblock.runtime.service.return_value = None
        self.assertFalse(self.xblock.reusable_configuration_id)

        self.assertTrue(self.are_fields_editable(fields=[
            'lti_version', 'lti_1p3_launch_url', 'launch_url', 'has_score', 'weight',
        ]))

    def test_lti_1p3_fields_appear(self):
        """
        Test that LTI 1.3 XBlock's fields appear when `lti_1p3_enabled` returns True.
        """
        self.assertTrue(
            self.are_fields_editable(
                fields=[
                    'lti_version',
                    'lti_1p3_launch_url',
                    'lti_1p3_oidc_url',
                    'lti_1p3_tool_key_mode',
                    'lti_1p3_tool_keyset_url',
                    'lti_1p3_tool_public_key',
                    'lti_advantage_deep_linking_enabled',
                    'lti_advantage_deep_linking_launch_url',
                    'lti_1p3_enable_nrps'
                ]
            )
        )

    def test_external_config_fields_are_editable_only_when_waffle_flag_is_set(self):
        """
        Test that the external configuration fields are editable only when the waffle flag is set.
        """
        self.mock_filter_enabled.return_value = True
        self.assertTrue(self.are_fields_editable(fields=['config_type', 'external_config']))

        self.mock_filter_enabled.return_value = False
        self.assertFalse(self.are_fields_editable(fields=['config_type', 'external_config']))

    @ddt.idata(product([True, False], [True, False]))
    @ddt.unpack
    def test_database_config_fields_are_editable_only_when_waffle_flag_is_set(self, filter_enabled, db_enabled):
        """
        Test that the database configuration fields are editable only when the waffle flag is set.
        """
        self.mock_filter_enabled.return_value = filter_enabled

        assert_fn = None
        # If either flag is enabled, 'config_type' should be editable.
        if db_enabled or filter_enabled:
            assert_fn = self.assertTrue
        else:
            assert_fn = self.assertFalse

        self.mock_database_config_enabled.return_value = db_enabled

        assert_fn(self.are_fields_editable(fields=['config_type']))

    @ddt.idata(product([True, False], [True, False]))
    @ddt.unpack
    def test_config_type_values(self, filter_enabled, db_enabled):
        """
        Test that only the appropriate values for config_type are available as options, depending on the state of the
        appropriate waffle flags.
        """
        self.mock_filter_enabled.return_value = filter_enabled
        self.mock_database_config_enabled.return_value = db_enabled

        values = valid_config_type_values(self.xblock)

        expected_values = ["new"]
        if self.mock_filter_enabled:
            expected_values.append('external')
        if self.mock_database_config_enabled:
            expected_values.append('database')

        for value in values:
            self.assertIn(value['value'], expected_values)


class TestGetLti1p1Consumer(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock.get_lti_consumer()
    """
    @patch('lti_consumer.models.LtiConsumer1p1')
    def test_lti_1p1_consumer_created(self, mock_lti_consumer):
        """
        Test LtiConsumer1p1 is created with the registration's launch URL, key and secret.

        The block's own launch_url field and the legacy course passport are not sources.
        """
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1)
        self.xblock.launch_url = 'http://block.example/never-read'

        with patch('lti_consumer.plugin.compat.load_enough_xblock', return_value=self.xblock):
            self.xblock.get_lti_consumer()

        mock_lti_consumer.assert_called_with(TOOL_1P1_LAUNCH_URL, 'test-key', 'test-secret')


class TestExtractRealUserData(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock.extract_real_user_data()
    """

    def test_get_real_user_callable(self):
        """
        Test user_email, and user_username available, but not user_language
        See also documentation of new user service:
        https://github.com/openedx/XBlock/blob/master/xblock/reference/user_service.py
        """
        fake_user = Mock()
        fake_user_email = 'abc@example.com'
        fake_user.emails = [fake_user_email]
        fake_username = 'fake'
        fake_user.opt_attrs = {
            "edx-platform.username": fake_username,
            "edx-platform.is_authenticated": True,
        }

        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)

        real_user_data = self.xblock.extract_real_user_data()
        self.assertEqual(real_user_data['user_email'], fake_user_email)
        self.assertEqual(real_user_data['user_username'], fake_username)
        self.assertIsNone(real_user_data['user_language'])

    def test_get_real_user_callable_with_language_preference(self):
        """
        Test user_language available
        See also documentation of new user service:
        https://github.com/openedx/XBlock/blob/master/xblock/reference/user_service.py
        """
        fake_user = Mock()
        fake_user.emails = ['abc@example.com']
        fake_user.full_name = 'fake'
        pref_language = "en"
        fake_user.opt_attrs = {
            "edx-platform.user_preferences": {
                "pref-lang": "en"
            },
            "edx-platform.is_authenticated": True,
        }

        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)

        real_user_data = self.xblock.extract_real_user_data()
        self.assertEqual(real_user_data['user_language'], pref_language)

    def test_unauthenticated_user(self):
        """
        Test that an LtiError is raised when the user is unauthenticated.
        """
        fake_user = Mock()
        fake_user.opt_attrs = {
            "edx-platform.is_authenticated": False,
        }

        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)

        with self.assertRaises(LtiError):
            self.xblock.extract_real_user_data()


@ddt.ddt
class TestLti1p1UserId(TestLtiConsumerXBlock):
    """ Unit tests for the get_lti_1p1_user_id and get_lti_1p1_user_from_user_id methods"""
    def setUp(self):
        super().setUp()

        # Mock out the anonymous_user_id and external_user_id properties.
        fake_user = Mock()
        fake_user.opt_attrs = {
            'edx-platform.user_id': 1,
            'edx-platform.user_role': 'studnent',
            'edx-platform.is_authenticated': True,
            'edx-platform.anonymous_user_id': 'anonymous_user_id',
        }
        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.xblock.runtime.service(self, 'user').get_external_user_id = Mock(return_value="external_user_id")

    @ddt.data(
        (True, 'external_user_id'),
        (False, 'anonymous_user_id'),
    )
    @ddt.unpack
    def test_external_user_id_flag_enabled(self, external_user_id_1p1_launches_enabled_value, expected_value):
        with patch('lti_consumer.lti_xblock.external_user_id_1p1_launches_enabled') as \
                external_user_id_1p1_launches_enabled:
            external_user_id_1p1_launches_enabled.return_value = external_user_id_1p1_launches_enabled_value
            self.assertEqual(self.xblock.get_lti_1p1_user_id(), expected_value)

    @patch('lti_consumer.lti_xblock.compat')
    @ddt.data(True, False)
    def test_get_lti_1p1_user_from_user_id(
            self,
            external_user_id_1p1_launches_enabled,
            compat_mock):

        # Set the mock user objects for user objects associated with an anonymous_user_id and an external_user_id.
        mock_anonymous_user = Mock()
        mock_external_user = Mock()

        self.xblock.runtime.service(self, 'user').get_user_by_anonymous_id = Mock(return_value=mock_anonymous_user)
        compat_mock.get_user_from_external_user_id.return_value = mock_external_user

        with patch('lti_consumer.lti_xblock.external_user_id_1p1_launches_enabled') as \
                mock_external_user_id_1p1_launches_enabled:
            mock_external_user_id_1p1_launches_enabled.return_value = external_user_id_1p1_launches_enabled

            user = self.xblock.get_lti_1p1_user_from_user_id('user_id')

            if external_user_id_1p1_launches_enabled:
                self.assertEqual(user, mock_external_user)
            else:
                self.assertEqual(user, mock_anonymous_user)

    @patch('lti_consumer.lti_xblock.external_user_id_1p1_launches_enabled')
    @patch('lti_consumer.lti_xblock.compat')
    def test_get_lti_1p1_user_from_user_id_lti_error(self, compat_mock, mock_external_user_id_1p1_launches_enabled):
        mock_external_user_id_1p1_launches_enabled.return_value = True
        compat_mock.get_user_from_external_user_id.side_effect = LtiError()

        user = self.xblock.get_lti_1p1_user_from_user_id('user_id')
        self.assertEqual(user, None)


class TestStudentView(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock.student_view()
    """

    def setUp(self):
        super().setUp()
        # Presentation reads the selected registration's consumer, never a provisioning read.
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1)

    def test_has_score_false(self):
        """
        Test `has_score` is True
        """
        self.xblock.has_score = False
        fragment = self.xblock.student_view({})

        self.assertNotIn(HTML_PROBLEM_PROGRESS, fragment.content)

    def test_has_score_true(self):
        """
        Test `has_score` is True and `weight` has been configured
        """
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, enable_grading=True)
        fragment = self.xblock.student_view({})

        self.assertIn(HTML_PROBLEM_PROGRESS, fragment.content)

    def test_has_score_comes_from_the_registration_not_the_block_field(self):
        """
        The rendered grading switch is the registration's: the block's own field cannot
        turn progress rendering on for a reusable placement.
        """
        self.xblock.has_score = True
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, enable_grading=False)
        fragment = self.xblock.student_view({})

        self.assertNotIn(HTML_PROBLEM_PROGRESS, fragment.content)

    def test_presentation_renders_the_registration_defaults(self):
        """
        Display name, launch target, heights and button text are rendered from the
        registration, not from the block's own fields.
        """
        self.xblock.display_name = 'Block display name'
        self.xblock.launch_target = 'new_window'
        self.xblock.inline_height = 5
        self.xblock.modal_height = 5
        self.xblock.modal_width = 5
        self.xblock.button_text = 'Block button'
        self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            display_name='Registration name',
            open_tool_in='iframe',
            inline_height=640,
            modal_height=60,
            modal_width=70,
            launch_button_text='Registration button',
        )

        context = self.xblock._get_context_for_template()  # pylint: disable=protected-access

        self.assertEqual(context['display_name'], 'Registration name')
        self.assertEqual(context['launch_target'], 'iframe')
        self.assertEqual(context['inline_height'], 640)
        self.assertEqual(context['modal_width'], 70)
        self.assertEqual(context['modal_vertical_offset'], 20)
        self.assertEqual(context['modal_horizontal_offset'], 15)
        self.assertEqual(context['button_text'], 'Registration button')

    def test_presentation_keeps_explicit_falsy_overrides(self):
        """
        An explicit placement override decides by presence: a tool hidden, grading off, a
        zero weight and an empty button text are rendered exactly as overridden.
        """
        self.xblock.display_name = 'Block display name'
        self.xblock.hide_launch = False
        self.xblock.has_score = True
        self.xblock.weight = 7
        self.xblock.button_text = 'Block button'
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1)
        self.xblock.placement_overrides = {
            'hide_launch': True,
            'has_score': False,
            'weight': 0,
            'button_text': '',
            'inline_height': 0,
        }
        self.xblock.save()

        context = self.xblock._get_context_for_template()  # pylint: disable=protected-access

        self.assertTrue(context['hide_launch'])
        self.assertFalse(context['has_score'])
        self.assertEqual(context['weight'], 0)
        self.assertEqual(context['button_text'], '')
        self.assertEqual(context['inline_height'], 0)
        self.assertIsNone(self.xblock.max_score())

    def test_launch_target_iframe(self):
        """
        Test when `launch_target` is iframe
        """
        self.xblock.launch_target = 'iframe'
        fragment = self.xblock.student_view({})

        self.assertNotIn(HTML_LAUNCH_MODAL_BUTTON, fragment.content)
        self.assertNotIn(HTML_LAUNCH_NEW_WINDOW_BUTTON, fragment.content)
        self.assertIn(HTML_IFRAME, fragment.content)

    def test_launch_target_modal(self):
        """
        Test when `launch_target` is modal
        """
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, open_tool_in='modal')
        fragment = self.xblock.student_view({})

        self.assertIn(HTML_LAUNCH_MODAL_BUTTON, fragment.content)
        self.assertNotIn(HTML_LAUNCH_NEW_WINDOW_BUTTON, fragment.content)
        self.assertIn(HTML_IFRAME, fragment.content)

    def test_launch_target_new_window(self):
        """
        Test when `launch_target` is iframe
        """
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, open_tool_in='new_window')
        fragment = self.xblock.student_view({})

        self.assertIn(HTML_LAUNCH_NEW_WINDOW_BUTTON, fragment.content)
        self.assertNotIn(HTML_LAUNCH_MODAL_BUTTON, fragment.content)
        self.assertNotIn(HTML_IFRAME, fragment.content)

    def test_an_unsupported_stored_launch_target_renders_the_registration_control(self):
        """
        A persisted override value the field's values cannot render inherits instead.

        Rendering no launch control at all would hide a working tool from learners.
        """
        field_data = self.xblock._field_data  # pylint: disable=protected-access
        field_data._kvs.set(  # pylint: disable=protected-access
            field_data._key(self.xblock, 'placement_overrides'),  # pylint: disable=protected-access
            {'launch_target': 'popup'},
        )

        fragment = self.xblock.student_view({})

        self.assertIn(HTML_IFRAME, fragment.content)
        self.assertNotIn(HTML_LAUNCH_MODAL_BUTTON, fragment.content)

    def test_launch_url_comes_from_the_registration(self):
        """
        The LTI 1.1 launch URL a learner sees is the registration's, not the block's field.
        """
        self.xblock.launch_url = 'http://block.example/never-read'
        context = self.xblock._get_context_for_template()  # pylint: disable=protected-access

        self.assertEqual(context['launch_url'], TOOL_1P1_LAUNCH_URL)

    def test_registration_without_a_launch_url_renders_a_launch_error(self):
        """
        An incomplete registration is reported instead of rendered: the block's own
        launch_url field cannot fill the gap.
        """
        self.xblock.launch_url = 'http://block.example/never-read'
        self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            lti_1p1_launch_url='',
        )
        fragment = self.xblock.student_view({})

        self.assertIn('There was an error while launching the LTI tool', fragment.content)
        self.assertIn('The selected reusable configuration is incomplete.', fragment.content)
        self.assertNotIn(HTML_IFRAME, fragment.content)

    def test_hide_launch_hides_a_complete_registration_launch(self):
        """
        `hide_launch` hides a launch that resolves; it does not hide a resolution failure.

        The rendered switch is the registration's (or its placement override's), not the
        block's own field.
        """
        self.xblock.hide_launch = False
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, hide_external_tool=True)
        fragment = self.xblock.student_view({})

        self.assertNotIn(HTML_ERROR_MESSAGE, fragment.content)
        self.assertNotIn(HTML_IFRAME, fragment.content)

    def test_pii_sharing_ignores_non_allowlisted_placement_overrides(self):
        """
        The PII policy is not an allowlisted setting: a placement override cannot widen or
        narrow what the block shares, and the course gate still decides.
        """
        self.xblock.ask_to_send_email = False
        self.xblock.ask_to_send_username = True
        self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            pii_share_email=True,
            pii_share_username=False,
        )
        self.xblock.placement_overrides = {'ask_to_send_email': False, 'ask_to_send_username': True}
        self.xblock.save()

        with patch.object(LtiConsumerXBlock, 'get_pii_sharing_enabled', return_value=True):
            context = self.xblock._get_context_for_template()  # pylint: disable=protected-access

        self.assertTrue(context['ask_to_send_email'])
        self.assertFalse(context['ask_to_send_username'])

    def test_author_view(self):
        """
        Test that the `author_view` is the same as student view when using LTI 1.1.
        """
        self.assertEqual(
            self.xblock.student_view({}).content,
            self.xblock.author_view({}).content
        )


class TestExternalPresentation(TestLtiConsumerXBlock):
    """
    An external configuration keeps the block's own presentation and grading sources.
    """

    externals = {
        'version': 'lti_1p1',
        'lti_1p1_launch_url': 'http://external.example/launch',
        'lti_1p1_client_key': 'external-key',
        'lti_1p1_client_secret': 'external-secret',
    }

    def setUp(self):
        super().setUp()
        self.xblock.config_type = 'external'
        self.xblock.external_config = 'test:external'
        LtiConfiguration.objects.create(
            location=self.xblock.scope_ids.usage_id,
            version=LtiConfiguration.LTI_1P1,
            config_store=LtiConfiguration.CONFIG_EXTERNAL,
            external_id='test:external',
        )

    def test_a_provider_that_omits_its_version_uses_the_authored_version_not_the_row(self):
        """
        Dispatch and the built tool agree on the authored fallback, never the stored column.

        A provider that omits its version leaves the block's own lti_version as the single
        source, so the rendered launch control is the one the consumer actually serves.
        """
        externals = {key: value for key, value in self.externals.items() if key != 'version'}
        # The stored column is stale and nothing keeps it current.
        LtiConfiguration.objects.filter(location=self.xblock.scope_ids.usage_id).update(
            version=LtiConfiguration.LTI_1P3,
        )

        with patch(
            'lti_consumer.models.get_external_config_from_filter',
            return_value=externals,
        ):
            snapshot = self.xblock._get_branch_snapshot()  # pylint: disable=protected-access
            one_one = self.xblock._get_branch_snapshot(expected_version='lti_1p1')  # pylint: disable=protected-access
            one_three = self.xblock._get_branch_snapshot(expected_version='lti_1p3')  # pylint: disable=protected-access
            context = self.xblock._get_context_for_template(snapshot)  # pylint: disable=protected-access

        self.assertIsNotNone(one_one)
        self.assertIsNone(one_three)
        self.assertEqual(snapshot.resolved.version, LtiConfiguration.LTI_1P1)
        self.assertIsInstance(snapshot.consumer, LtiConsumer1p1)
        self.assertEqual(snapshot.consumer.lti_launch_url, 'http://external.example/launch')
        self.assertEqual(context['lti_version'], LtiConfiguration.LTI_1P1)
        self.assertEqual(context['launch_url'], 'http://external.example/launch')

    def test_a_provider_that_omits_its_version_dispatches_as_the_authored_version(self):
        """
        An unversioned 1.3 provider dispatches as 1.3 because the block authors that.

        The placement row is created with the model default, so its stale 'lti_1p1' column
        used to send an unversioned LTI 1.3 provider's launch to an LTI 1.1 tool.
        """
        externals = {
            'lti_1p3_client_id': 'external-client-id',
            'lti_1p3_launch_url': 'http://external.example/launch',
            'lti_1p3_oidc_url': 'http://external.example/oidc',
            'lti_1p3_private_key': RSA.generate(1024).export_key('PEM').decode(),
            'lti_1p3_private_key_id': 'external-key-id',
            'lti_1p3_tool_keyset_url': 'http://external.example/keyset',
        }
        self.xblock.lti_version = LtiConfiguration.LTI_1P3
        placement = LtiConfiguration.objects.get(location=self.xblock.scope_ids.usage_id)
        self.assertEqual(placement.version, LtiConfiguration.LTI_1P1)

        with patch(
            'lti_consumer.models.get_external_config_from_filter',
            return_value=externals,
        ), patch(
            'lti_consumer.models.external_multiple_launch_urls_enabled',
            return_value=False,
        ):
            snapshot = self.xblock._get_branch_snapshot(  # pylint: disable=protected-access
                expected_version=LtiConfiguration.LTI_1P3,
            )

        self.assertIsNotNone(snapshot)
        self.assertEqual(snapshot.resolved.version, LtiConfiguration.LTI_1P3)
        self.assertIsInstance(snapshot.consumer, LtiAdvantageConsumer)

    def test_a_launch_uses_the_authored_provider_not_the_placement_row(self):
        """
        The provider this content authors is the one a learner launch addresses.

        The row's stored ID is a copy nothing keeps current, so it cannot redirect the launch
        to another tool.
        """
        self.xblock.external_config = 'authored:provider'
        LtiConfiguration.objects.filter(location=self.xblock.scope_ids.usage_id).update(
            external_id='stale:provider',
        )
        providers = {
            'authored:provider': dict(self.externals, lti_1p1_launch_url='http://authored.example/launch'),
            'stale:provider': dict(self.externals, lti_1p1_launch_url='http://stale.example/launch'),
        }

        with patch(
            'lti_consumer.models.get_external_config_from_filter',
            side_effect=lambda context, config_id: providers.get(config_id, {}),
        ) as provider:
            snapshot = self.xblock._get_branch_snapshot()  # pylint: disable=protected-access
            context = self.xblock._get_context_for_template(snapshot)  # pylint: disable=protected-access

        self.assertTrue(provider.call_args_list)
        self.assertTrue(
            all(call.args == ({}, 'authored:provider') for call in provider.call_args_list),
        )
        self.assertIsInstance(snapshot.consumer, LtiConsumer1p1)
        self.assertEqual(snapshot.consumer.lti_launch_url, 'http://authored.example/launch')
        self.assertEqual(context['launch_url'], 'http://authored.example/launch')

    def test_a_placement_without_an_authored_external_id_renders_a_denial_without_the_provider(self):
        """A missing authored provider ID is a typed denial; the row's copy does not fill in."""
        self.xblock.external_config = ''

        with patch('lti_consumer.models.get_external_config_from_filter') as provider:
            fragment = self.xblock.student_view({})

        self.assertIn('There was an error while launching the LTI tool', fragment.content)
        provider.assert_not_called()

    def test_an_external_provider_with_an_unsupported_version_renders_a_denial(self):
        """An unsupported provider version is a typed denial, never a crash."""
        externals = dict(self.externals, version='lti_2p0')

        with patch(
            'lti_consumer.models.get_external_config_from_filter',
            return_value=externals,
        ):
            fragment = self.xblock.student_view({})

        self.assertIn('There was an error while launching the LTI tool', fragment.content)

    def test_an_external_placement_keeps_the_block_pii_fields(self):
        """External mode is the only mode that authors its PII selections on the block."""
        self.xblock.ask_to_send_username = True
        self.xblock.ask_to_send_full_name = False
        self.xblock.ask_to_send_email = True

        resolved = resolve(self.xblock)
        self.assertTrue(resolved.external)
        self.assertEqual(
            self.xblock._get_pii_sharing_selections(resolved),  # pylint: disable=protected-access
            (True, False, True),
        )
        # An authoring surface resolves the branch itself and must agree.
        self.assertEqual(
            self.xblock._get_pii_sharing_selections(),  # pylint: disable=protected-access
            (True, False, True),
        )

    def test_external_presentation_renders_the_block_fields(self):
        """
        Every allowlisted presentation row is still the block's own field in external mode.
        """
        self.xblock.display_name = 'Block name'
        self.xblock.hide_launch = True
        self.xblock.has_score = True
        self.xblock.weight = 3
        self.xblock.inline_height = 321
        self.xblock.button_text = 'Block button'

        with patch(
            'lti_consumer.models.get_external_config_from_filter',
            return_value=self.externals,
        ):
            context = self.xblock._get_context_for_template()  # pylint: disable=protected-access

        self.assertEqual(context['launch_url'], 'http://external.example/launch')
        self.assertEqual(context['display_name'], 'Block name')
        self.assertTrue(context['hide_launch'])
        self.assertTrue(context['has_score'])
        self.assertEqual(context['weight'], 3)
        self.assertEqual(context['inline_height'], 321)
        self.assertEqual(context['button_text'], 'Block button')

    def test_external_custom_parameters_stay_the_block_list(self):
        """
        An external placement's custom parameters are the block's own list and switch.
        """
        self.xblock.custom_parameters = ['block=value']
        self.xblock.enable_processors = False

        with patch.object(LtiConsumerXBlock, 'get_parameter_processors', return_value=[]) as processors:
            parameters = self.xblock.get_lti_1p3_custom_parameters(resolve(self.xblock))

        self.assertEqual(parameters, {'block': 'value'})
        processors.assert_called_once_with(False)


class TestLaunchDenialHandling(TestLtiConsumerXBlock):
    """Runtime launch denials surface as controlled responses, not exceptions."""

    def setUp(self):
        super().setUp()
        # Service callbacks resolve the published branch; this block is that branch.
        published_patcher = patch('lti_consumer.plugin.compat.load_published_xblock')
        self.addCleanup(published_patcher.stop)
        published_patcher.start().return_value = self.xblock

    def _bind(self, version, is_active=True, **registration_overrides):
        """Select a registration with the given state on this block and serve its row."""
        return self.bind_placement(
            version=version,
            is_active=is_active,
            **registration_overrides,
        )

    def test_the_lti_1p1_launch_handler_denies_a_missing_service_row_without_creating_one(self):
        """
        A launch of a published placement with no service row is denied, not provisioned.

        The runtime read used to create the row; now the publishing path owns it and the
        read reports its absence.
        """
        configuration = make_reusable_configuration(
            version=ReusableLtiConfiguration.LTI_1P1,
            **make_registration_fields(),
        )
        self.xblock.reusable_configuration_id = str(configuration.passport_id)
        self.xblock.save()
        LtiConfiguration.objects.filter(location=self.xblock.scope_ids.usage_id).delete()

        response = self.xblock.lti_launch_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 403)
        self.assertIn('no service row', response.text)
        self.assertTrue(ReusableLtiConfiguration.objects.filter(pk=configuration.pk).exists())
        self.assertFalse(LtiConfiguration.objects.filter(location=self.xblock.scope_ids.usage_id).exists())

    def test_the_lti_1p1_launch_handler_denies_an_unbound_placement(self):
        """
        A placement with a service row but no selected registration is denied by name.

        The handler catches the typed resolution error; it never surfaces as a 500.
        """
        self._bind(version=ReusableLtiConfiguration.LTI_1P1)
        self.xblock.reusable_configuration_id = ''
        self.xblock.save()

        response = self.xblock.lti_launch_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 403)
        self.assertIn('no reusable configuration selected', response.text)

    def test_the_lti_1p1_launch_handler_denies_an_unassigned_version(self):
        """
        A stored NULL version denies the LTI 1.1 launch form instead of raising.
        """
        self._bind(version=None)

        response = self.xblock.lti_launch_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 403)
        self.assertIn('There was an error while launching the LTI tool', response.text)

    def test_the_lti_1p1_launch_handler_denies_an_inactive_registration(self):
        """
        An inactive registration denies the LTI 1.1 launch form instead of raising.
        """
        self._bind(version=LtiConfiguration.LTI_1P1, is_active=False)

        response = self.xblock.lti_launch_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 403)

    def test_the_access_token_handler_denies_an_unusable_registration(self):
        """
        A stored NULL version denies the XBlock token handler instead of raising.
        """
        self.xblock.lti_version = 'lti_1p3'
        self.xblock.save()
        self._bind(version=None)

        # The published endpoint owns the response: it cannot resolve a version, so it
        # raises Http404 exactly as it does for every other unresolvable placement.
        with self.assertRaises(Http404):
            self.xblock.lti_1p3_access_token(make_request('', 'POST'))

    def test_the_student_view_denies_an_unusable_registration(self):
        """
        A stored NULL version renders a launch error instead of raising.
        """
        self.xblock.lti_version = 'lti_1p3'
        self.xblock.save()
        self._bind(version=None)

        with patch.object(LtiConsumerXBlock, 'get_pii_sharing_enabled', return_value=False):
            fragment = self.xblock.student_view({})

        self.assertIn('There was an error while launching the LTI tool', fragment.content)

    def test_the_author_view_denies_an_unusable_registration(self):
        """
        A stored NULL version renders a launch error in the author view instead of raising.
        """
        self.xblock.lti_version = 'lti_1p3'
        self.xblock.save()
        self._bind(version=None)

        with patch.object(LtiConsumerXBlock, 'get_pii_sharing_enabled', return_value=False):
            fragment = self.xblock.author_view({})

        self.assertIn('There was an error while launching the LTI tool', fragment.content)

    def test_the_student_view_renders_the_registration_version_not_the_block_field(self):
        """
        A reusable placement has one version, the selected registration's.

        The placement-level version mismatch this class used to deny no longer exists:
        toggling the block field does not move a placement to another registration.
        """
        self.xblock.lti_version = 'lti_1p3'
        self.xblock.save()
        self._bind(version=ReusableLtiConfiguration.LTI_1P1)

        with patch.object(LtiConsumerXBlock, 'get_pii_sharing_enabled', return_value=False):
            fragment = self.xblock.student_view({})

        self.assertEqual(self.xblock.get_resolved_lti_version(), 'lti_1p1')
        self.assertNotIn('There was an error while launching the LTI tool', fragment.content)

    def test_the_lti_1p1_launch_handler_denies_a_lti_1p3_placement_without_building_it(self):
        """
        The LTI 1.1 launch form refuses a placement resolved to another version before a
        service row is read or a consumer is built, so no 1.3 tool is ever constructed.
        """
        self._bind(version=ReusableLtiConfiguration.LTI_1P3)

        with patch.object(LtiConfiguration, 'get_lti_consumer', autospec=True) as get_lti_consumer, \
                patch('lti_consumer.api.get_placement_configuration') as get_placement:
            response = self.xblock.lti_launch_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 403)
        self.assertIn('not configured for LTI 1.1', response.text)
        get_lti_consumer.assert_not_called()
        get_placement.assert_not_called()

    def test_the_result_service_handler_denies_an_unbound_placement(self):
        """
        An unbound placement denies the result callback with a 404, not a 500.
        """
        self._bind(version=ReusableLtiConfiguration.LTI_1P1)
        self.xblock.reusable_configuration_id = ''
        self.xblock.save()

        response = self.xblock.result_service_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 404)

    def test_the_result_service_handler_denies_a_lti_1p3_registration(self):
        """
        A placement resolved to LTI 1.3 has no LTI 1.1 result credentials.

        The handler fails closed instead of calling the 1.1-only outcome setter on a 1.3
        consumer, which used to raise AttributeError out of the handler.
        """
        self._bind(version=ReusableLtiConfiguration.LTI_1P3)

        response = self.xblock.result_service_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 404)

    def test_the_result_service_handler_denies_an_unusable_external_configuration(self):
        """
        Outcomes fail closed when an external configuration supplies no usable version.

        The placement/registration version mismatch this test used to cover is gone: a
        reusable placement's version is its registration's, so no mismatch can arise.
        """
        LtiConfiguration.objects.filter(location=self.xblock.scope_ids.usage_id).delete()
        self.xblock.config_type = 'external'
        self.xblock.external_config = 'test:external'
        self.xblock.save()
        LtiConfiguration.objects.create(
            location=self.xblock.scope_ids.usage_id,
            version=LtiConfiguration.LTI_1P1,
            config_store=LtiConfiguration.CONFIG_EXTERNAL,
            external_id='test:external',
        )

        with patch(
            'lti_consumer.models.get_external_config_from_filter',
            return_value={'version': 'lti_1p2'},
        ):
            response = self.xblock.result_service_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 404)


class TestPublishedBranchConsistency(TestLtiConsumerXBlock):
    """
    A branch whose authored launch inputs differ from the published branch cannot launch.

    The public LTI 1.3 launch callback and every placement-addressed service callback
    resolve the published branch only, so a preview of a draft that differs from it would
    start a launch the callback does not serve. Such a branch is refused early, before any
    launch data is cached or any message hint is issued.
    """

    def setUp(self):
        super().setUp()
        self.xblock.lti_version = 'lti_1p3'
        self.xblock.save()
        self.placement, self.configuration = self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P3,
            lti_1p3_client_id='draft-client-id',
            grade_weight=4,
        )
        self.xblock.runtime.service.return_value = None

    def enable_deep_linking(self):
        """Enable Deep Linking on this branch's registration."""
        self.configuration.lti_advantage_deep_linking_enabled = True
        self.configuration.lti_advantage_deep_linking_launch_url = 'http://tool.example/deep-link'
        self.configuration.save()

    def launch_data(self):
        """Return the launch data for a launch of this placement."""
        return Lti1p3LaunchData(
            user_id='1',
            user_role='student',
            config_id=self.placement.config_id,
            resource_link_id=str(self.xblock.scope_ids.usage_id),
        )

    def serve_published(self, **fields):
        """Serve a published branch that copies this branch's authored inputs, then fields."""
        published = make_xblock('lti_consumer', LtiConsumerXBlock, {})
        for name in ('config_type', 'reusable_configuration_id', 'placement_overrides'):
            setattr(published, name, getattr(self.xblock, name))
        for name, value in fields.items():
            setattr(published, name, value)
        self.compat.load_published_xblock.side_effect = lambda usage_key: published
        self._published_block_patch.return_value = published
        return published

    def test_a_draft_with_a_distinct_selection_cannot_start_a_launch(self):
        """
        A distinct draft selection is refused, visibly, before any launch is prepared.

        Distinct selection is the whole difference: the draft selects its own registration
        while the published branch selects another, so the callback would serve the other.
        """
        self.enable_deep_linking()
        other = make_reusable_configuration(
            version=ReusableLtiConfiguration.LTI_1P3,
            **make_registration_fields(),
        )
        self.serve_published(reusable_configuration_id=str(other.passport_id))

        with patch.object(LtiConsumerXBlock, 'get_lti_1p3_launch_data') as launch_data, \
                patch('lti_consumer.api.get_lti_1p3_launch_info') as launch_info:
            fragment = self.xblock.author_view({})

        self.assertIn(LTI_1P3_LAUNCH_UNAVAILABLE, fragment.content)
        # No preflight URL, so no deep linking or OIDC launch is initiated or cached.
        launch_data.assert_not_called()
        launch_info.assert_not_called()
        # Deep Linking is configured, but this branch cannot start the flow.
        self.assertNotIn(DEEP_LINKING_CONFIGURE_LINK, fragment.content)
        # The author still sees the tool registration information of this branch.
        self.assertIn('draft-client-id', fragment.content)

    def test_a_draft_with_a_distinct_override_map_cannot_start_a_launch(self):
        """An override difference alone is enough: the callback would use the published map."""
        self.serve_published(placement_overrides={'display_name': 'Published name'})
        self.xblock.placement_overrides = {'display_name': 'Draft name'}
        self.xblock.save()

        with override_settings(SERVICE_VARIANT='lms'), \
                patch.object(LtiConsumerXBlock, 'get_lti_1p3_launch_data') as launch_data:
            fragment = self.xblock.student_view({})

        self.assertIn(LTI_1P3_LAUNCH_UNAVAILABLE, fragment.content)
        self.assertNotIn(HTML_IFRAME, fragment.content)
        launch_data.assert_not_called()

    def test_a_matching_published_branch_offers_the_deep_linking_configuration(self):
        """Deep Linking is enabled and the branches match, so the author can configure the tool."""
        self.enable_deep_linking()
        self.serve_published()

        with patch.object(LtiConsumerXBlock, 'get_lti_1p3_launch_data', return_value=self.launch_data()):
            fragment = self.xblock.author_view({})

        self.assertNotIn(LTI_1P3_LAUNCH_UNAVAILABLE, fragment.content)
        self.assertIn(DEEP_LINKING_CONFIGURE_LINK, fragment.content)

    def test_a_draft_override_equal_to_the_default_still_diverges(self):
        """An authored value equal to the registration default is still an authored input."""
        self.serve_published(placement_overrides={})
        self.xblock.placement_overrides = {'weight': 4}
        self.xblock.save()

        with patch.object(LtiConsumerXBlock, 'get_lti_1p3_launch_data') as launch_data:
            fragment = self.xblock.author_view({})

        self.assertIn(LTI_1P3_LAUNCH_UNAVAILABLE, fragment.content)
        launch_data.assert_not_called()

    def test_a_matching_published_branch_keeps_the_author_launch_information(self):
        """The same authored inputs resolve the same placement, so the launch stays."""
        self.serve_published()

        with patch.object(LtiConsumerXBlock, 'get_lti_1p3_launch_data', return_value=None), \
                patch('lti_consumer.api.get_lti_1p3_launch_info', return_value={}) as launch_info:
            fragment = self.xblock.author_view({})

        self.assertNotIn(LTI_1P3_LAUNCH_UNAVAILABLE, fragment.content)
        launch_info.assert_called_once()

    def test_a_diverged_draft_preview_does_not_seed_the_declarative_line_item(self):
        """A render of a branch the callbacks do not serve creates no shared LineItem.

        The preview still builds its tool and enables the service, but creates no row; a
        render of the matching published branch then seeds it.
        """
        other = make_reusable_configuration(
            version=ReusableLtiConfiguration.LTI_1P3,
            **make_registration_fields(),
        )
        self.serve_published(reusable_configuration_id=str(other.passport_id))

        with patch.object(LtiConsumerXBlock, 'get_lti_1p3_launch_data', return_value=None), \
                patch('lti_consumer.api.get_lti_1p3_launch_info', return_value={}):
            self.xblock.author_view({})

        self.assertFalse(LtiAgsLineItem.objects.exists())

        self.serve_published()

        with patch.object(LtiConsumerXBlock, 'get_lti_1p3_launch_data', return_value=None), \
                patch('lti_consumer.api.get_lti_1p3_launch_info', return_value={}):
            self.xblock.author_view({})

        self.assertEqual(LtiAgsLineItem.objects.count(), 1)

    def test_an_inert_authored_field_does_not_block_a_reusable_launch(self):
        """Only the selection and override map decide; block mode and settings are inert."""
        published = self.serve_published()
        published.config_type = 'database'
        published.display_name = 'Published content name'
        self.xblock.display_name = 'Draft content name'

        with patch.object(LtiConsumerXBlock, 'get_lti_1p3_launch_data', return_value=None), \
                patch('lti_consumer.api.get_lti_1p3_launch_info', return_value={}) as launch_info:
            fragment = self.xblock.author_view({})

        self.assertNotIn(LTI_1P3_LAUNCH_UNAVAILABLE, fragment.content)
        launch_info.assert_called_once()

    def test_a_reusable_render_resolves_only_the_caller_branch(self):
        """The published comparison reads authored inputs and never resolves a second time."""
        self.serve_published()

        with patch('lti_consumer.resolver.resolve', wraps=resolve) as resolver, \
                patch.object(LtiConsumerXBlock, 'get_lti_1p3_launch_data', return_value=None), \
                patch('lti_consumer.api.get_lti_1p3_launch_info', return_value={}):
            self.xblock.author_view({})

        self.assertEqual(resolver.call_count, 1)

    def test_a_malformed_stored_override_does_not_crash_a_render(self):
        """
        A map stored before validation existed is filtered on read, so the render resolves.

        The unusable entry inherits the registration default; the usable one stays exactly
        as stored.
        """
        field_data = self.xblock._field_data  # pylint: disable=protected-access
        field_data._kvs.set(  # pylint: disable=protected-access
            field_data._key(self.xblock, 'placement_overrides'),  # pylint: disable=protected-access
            {'weight': 'heavy', 'display_name': 'Kept name'},
        )
        self.serve_published()

        with patch.object(LtiConsumerXBlock, 'get_lti_1p3_launch_data', return_value=None), \
                patch('lti_consumer.api.get_lti_1p3_content_url', return_value='lti_1p3_content_url'):
            context = self.xblock._get_context_for_template()  # pylint: disable=protected-access

        self.assertEqual(context['display_name'], 'Kept name')
        self.assertEqual(context['weight'], 4)

    def test_a_stored_negative_weight_override_inherits(self):
        """A stored weight the field's declared minimum refuses is dropped on read."""
        field_data = self.xblock._field_data  # pylint: disable=protected-access
        field_data._kvs.set(  # pylint: disable=protected-access
            field_data._key(self.xblock, 'placement_overrides'),  # pylint: disable=protected-access
            {'weight': -3},
        )
        self.serve_published()

        with patch.object(LtiConsumerXBlock, 'get_lti_1p3_launch_data', return_value=None), \
                patch('lti_consumer.api.get_lti_1p3_content_url', return_value='lti_1p3_content_url'):
            context = self.xblock._get_context_for_template()  # pylint: disable=protected-access

        self.assertEqual(context['weight'], 4)

    def test_an_lms_render_does_not_reload_the_published_branch(self):
        """The LMS serves published content, so its own branch is not reloaded to compare it."""
        with test_utils.fake_modulestore_branch('published-only'), \
                patch.object(LtiConfiguration, 'get_lti_consumer') as get_lti_consumer:
            snapshot = self.xblock._get_branch_snapshot()  # pylint: disable=protected-access

        self.assertTrue(snapshot.serves_published)
        self._published_block_patch.assert_not_called()
        self.compat.load_published_xblock.assert_not_called()
        # Seeding still follows the served branch: an LMS render is that branch.
        self.assertTrue(get_lti_consumer.call_args.kwargs['seed_declarative_line_item'])

    def test_a_studio_preview_still_compares_the_published_branch(self):
        """Studio loads draft-preferred content, so the gate and the seeding rule stay."""
        self.serve_published(placement_overrides={})
        self.xblock.placement_overrides = {'weight': 4}

        with test_utils.fake_modulestore_branch('draft-preferred'), \
                patch.object(LtiConfiguration, 'get_lti_consumer') as get_lti_consumer:
            snapshot = self.xblock._get_branch_snapshot()  # pylint: disable=protected-access

        self.assertFalse(snapshot.serves_published)
        self._published_block_patch.assert_called_once()
        self.assertFalse(get_lti_consumer.call_args.kwargs['seed_declarative_line_item'])

    def test_a_draft_branch_is_never_treated_as_already_published(self):
        """A caller that asked for the draft branch keeps the gate, even under the LMS."""
        draft_usage = self.xblock.scope_ids.usage_id.for_branch('draft-branch')
        block = Mock(scope_ids=self.xblock.scope_ids._replace(usage_id=draft_usage))

        with test_utils.fake_modulestore_branch('published-only'):
            self.assertFalse(published_branch.is_already_published(block))

    def test_a_draft_store_branch_is_not_treated_as_already_published(self):
        """A store that serves the draft branch keeps the comparison."""
        with test_utils.fake_modulestore_branch('draft-preferred'):
            self.assertFalse(published_branch.is_already_published(self.xblock))


@ddt.ddt
class TestLtiLaunchHandler(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock.lti_launch_handler()
    """
    def setUp(self):
        super().setUp()
        self.mock_lti_consumer = Mock(
            lti_launch_url='https://test.co',
            generate_launch_request=Mock(return_value={
                'lti_message_type': 'basic-lti-launch-request',
                'lti_version': 'LTI_1p3',
                'roles': 'Student',
            })
        )
        self.xblock.get_lti_consumer = Mock(return_value=self.mock_lti_consumer)
        self.xblock.due = timezone.now()
        self.xblock.graceperiod = timedelta(days=1)
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1)

        # The handler builds the consumer from the one resolution it made for the
        # placement, so the build is the seam under test.
        consumer_patcher = patch.object(
            LtiConfiguration,
            'get_lti_consumer',
            autospec=True,
            return_value=self.mock_lti_consumer,
        )
        self.addCleanup(consumer_patcher.stop)
        self._consumer_patch = consumer_patcher.start()

        fake_user = Mock()
        fake_user_email = 'abc@example.com'
        fake_user.emails = [fake_user_email]

        fake_name = 'fáke fǔll ñamë'
        full_name_mock = PropertyMock(return_value=fake_name)
        type(fake_user).full_name = full_name_mock

        fake_username = 'fake'
        fake_user.opt_attrs = {
            "edx-platform.username": fake_username,
            "edx-platform.is_authenticated": True,
        }

        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)

        self.mock_external_user_ids_patcher = patch("lti_consumer.lti_xblock.external_user_id_1p1_launches_enabled")
        self.mock_external_user_ids_patcher_enabled = self.mock_external_user_ids_patcher.start()
        self.mock_external_user_ids_patcher_enabled.return_value = False
        self.addCleanup(self.mock_external_user_ids_patcher.stop)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.course')
    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.anonymous_user_id', PropertyMock(return_value=FAKE_USER_ID))
    def test_generate_launch_request_called(self, mock_course):
        """
        Test LtiConsumer.generate_launch_request is called and a 200 HTML response is returned
        """
        provider = 'lti_provider'
        key = 'test'
        secret = 'secret'
        type(mock_course).lti_passports = PropertyMock(return_value=[f"{provider}:{key}:{secret}"])

        request = make_request('', 'GET')
        response = self.xblock.lti_launch_handler(request)

        self.mock_lti_consumer.generate_launch_request.assert_called_with(self.xblock.resource_link_id)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content_type, 'text/html')

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.course')
    def test_lti_launch_handler_unauthenticated(self, mock_course):
        """
        Test that a 400 response an an appropriate template is rendered when a user is unauthenticated
        during an LTI launch according to the LMS's user service.
        """
        provider = 'lti_provider'
        key = 'test'
        secret = 'secret'
        type(mock_course).lti_passports = PropertyMock(return_value=[f"{provider}:{key}:{secret}"])

        fake_user = Mock()
        fake_user_email = 'abc@example.com'
        fake_user.emails = [fake_user_email]

        full_name_mock = PropertyMock(return_value='fake_full_name')
        type(fake_user).full_name = full_name_mock

        fake_username = 'fake'
        fake_user.opt_attrs = {
            "edx-platform.username": fake_username,
            "edx-platform.is_authenticated": True,
        }
        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)

        request = make_request('', 'GET')
        response = self.xblock.lti_launch_handler(request)

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.content_type, 'text/html')

        response_body = response.body.decode('utf-8')
        self.assertIn("There was an error while launching the LTI tool: ", response_body)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.course')
    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.anonymous_user_id', PropertyMock(return_value=FAKE_USER_ID))
    def test_publish_tracking_event(self, mock_course):
        """
        Test a tracking event is emitted when generating a launch request
        """
        provider = 'lti_provider'
        key = 'test'
        secret = 'secret'
        type(mock_course).lti_passports = PropertyMock(return_value=[f"{provider}:{key}:{secret}"])

        request = make_request('', 'GET')
        self.xblock.lti_launch_handler(request)
        self._mock_emit_track_event.assert_called_with(
            'edx.lti.xblock.launch_request',
            {
                'lti_version': 'LTI_1p3',
                'user_roles': 'Student',
                'launch_url': 'https://test.co',
            }
        )

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.anonymous_user_id', PropertyMock(return_value=FAKE_USER_ID))
    @patch(
        'lti_consumer.lti_xblock.LtiConsumerXBlock.get_settings',
        return_value={'parameter_processors': ['lti_consumer.tests.test_utils:dummy_processor']},
    )
    def test_launch_parameters_come_from_the_registration(self, mock_get_settings):  # pylint: disable=unused-argument
        """
        The launch sends the registration's grading switch, custom parameters, display
        name and processor switch, not the block's own fields.
        """
        self.xblock.has_score = False
        self.xblock.enable_processors = False
        self.xblock.custom_parameters = ['block=value']
        self.xblock.display_name = 'Block name'
        self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            enable_grading=True,
            custom_parameters=['registration=value'],
            display_name='Registration name',
            send_extra_parameters=True,
        )

        response = self.xblock.lti_launch_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 200)
        self.mock_lti_consumer.set_outcome_service_url.assert_called_once()
        parameters = self.mock_lti_consumer.set_custom_parameters.call_args[0][0]
        self.assertEqual(parameters['custom_registration'], 'value')
        self.assertEqual(parameters['custom_component_display_name'], 'Registration name')
        self.assertNotIn('custom_block', parameters)
        self.mock_lti_consumer.set_extra_claims.assert_called_with(
            test_utils.dummy_processor(self.xblock)
        )

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.anonymous_user_id', PropertyMock(return_value=FAKE_USER_ID))
    @patch(
        'lti_consumer.lti_xblock.LtiConsumerXBlock.get_settings',
        return_value={'parameter_processors': ['lti_consumer.tests.test_utils:dummy_processor']},
    )
    def test_launch_keeps_an_explicit_empty_and_disabled_override(self, mock_get_settings):  # pylint: disable=unused-argument
        """
        An explicit placement override decides by presence: no grading, no custom
        parameters and no processors are launched exactly as overridden.
        """
        self.xblock.has_score = True
        self.xblock.enable_processors = True
        self.xblock.custom_parameters = ['block=value']
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, enable_grading=True)
        self.xblock.placement_overrides = {
            'has_score': False,
            'custom_parameters': [],
            'enable_processors': False,
        }
        self.xblock.save()

        response = self.xblock.lti_launch_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 200)
        self.mock_lti_consumer.set_outcome_service_url.assert_not_called()
        parameters = self.mock_lti_consumer.set_custom_parameters.call_args[0][0]
        # The registration's own default name, with no custom parameters from either side.
        self.assertEqual(parameters['custom_component_display_name'], 'LTI Consumer')
        self.assertNotIn('custom_block', parameters)
        self.mock_lti_consumer.set_extra_claims.assert_not_called()

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.anonymous_user_id', PropertyMock(return_value=FAKE_USER_ID))
    @ddt.idata(product([True, False], [True, False], [True, False], [True, False]))
    @ddt.unpack
    def test_lti_launch_pii_sharing(
        self,
        pii_sharing_enabled,
        ask_to_send_username,
        ask_to_send_email,
        ask_to_send_full_name
    ):
        """
        Test that the values of the LTI 1.1 PII fields person_sourcedid and person_contact_email_primary that are set
        on the LTI consumer are actual values for those fields only when PII sharing is enabled. If PII sharing is not
        enabled, then the values should be None.
        """
        self.xblock.get_pii_sharing_enabled = Mock(return_value=pii_sharing_enabled)

        # The registration owns the PII selections a launch shares; the block's legacy
        # fields are set to the opposite and must never be sent.
        self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            pii_share_username=ask_to_send_username,
            pii_share_full_name=ask_to_send_full_name,
            pii_share_email=ask_to_send_email,
        )
        self.xblock.ask_to_send_username = not ask_to_send_username
        self.xblock.ask_to_send_full_name = not ask_to_send_full_name
        self.xblock.ask_to_send_email = not ask_to_send_email

        request = make_request('', 'GET')
        self.xblock.lti_launch_handler(request)

        set_user_data_kwargs = {
            'result_sourcedid': self.xblock.lis_result_sourcedid,
        }

        set_user_data_kwargs['person_sourcedid'] = 'fake' if pii_sharing_enabled and ask_to_send_username else None
        set_user_data_kwargs['person_name_full'] = (
            'fáke fǔll ñamë' if pii_sharing_enabled and ask_to_send_full_name else None
        )
        set_user_data_kwargs['person_contact_email_primary'] = (
            'abc@example.com' if pii_sharing_enabled and ask_to_send_email else None
        )

        self.mock_lti_consumer.set_user_data.assert_called_with(FAKE_USER_ID, 'Student,Learner', **set_user_data_kwargs)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.anonymous_user_id', PropertyMock(return_value=FAKE_USER_ID))
    def test_a_registration_selection_cannot_bypass_the_course_flag(self):
        """Registration-owned selections never widen course authorization."""
        self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            pii_share_username=True,
            pii_share_full_name=True,
            pii_share_email=True,
        )

        with patch('lti_consumer.api.get_lti_pii_sharing_state_for_course', return_value=False):
            self.xblock.lti_launch_handler(make_request('', 'GET'))

        self.mock_lti_consumer.set_user_data.assert_called_with(
            FAKE_USER_ID,
            'Student,Learner',
            result_sourcedid=self.xblock.lis_result_sourcedid,
            person_sourcedid=None,
            person_name_full=None,
            person_contact_email_primary=None,
        )

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.anonymous_user_id', PropertyMock(return_value=FAKE_USER_ID))
    def test_the_course_flag_allows_a_registration_selection_to_be_shared(self):
        """An enabled course flag lets the registration's selection reach the tool."""
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, pii_share_email=True)

        with patch('lti_consumer.api.get_lti_pii_sharing_state_for_course', return_value=True):
            self.xblock.lti_launch_handler(make_request('', 'GET'))

        self.mock_lti_consumer.set_user_data.assert_called_with(
            FAKE_USER_ID,
            'Student,Learner',
            result_sourcedid=self.xblock.lis_result_sourcedid,
            person_sourcedid=None,
            person_name_full=None,
            person_contact_email_primary='abc@example.com',
        )


class TestOutcomeServiceHandler(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock.outcome_service_handler()
    """

    def setUp(self):
        super().setUp()
        # Basic Outcomes is an LTI 1.1 service: it needs a resolved 1.1 registration.
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1)

    @patch('lti_consumer.outcomes.OutcomeService.handle_request')
    def test_handle_request_called(self, mock_handle_request):
        """
        Test OutcomeService.handle_request is called and a 200 XML response is returned
        """
        request = make_request('', 'POST')
        response = self.xblock.outcome_service_handler(request)

        assert mock_handle_request.called
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.content_type, 'application/xml')

    def test_the_outcome_handler_reuses_the_snapshotted_max_score(self):
        """
        Basic Outcomes publishes against the maximum resolved once for this request; the
        service does not resolve grading a second time.
        """
        parse_body = patch(
            'lti_consumer.outcomes.parse_grade_xml_body',
            return_value=('msg-id', 'sourced-id', 0.5, 'replaceResultRequest'),
        )
        with patch.object(LtiConsumerXBlock, 'max_score', return_value=5) as max_score, \
                patch.object(LtiConsumerXBlock, 'set_user_module_score') as set_score, \
                patch.object(LtiConsumerXBlock, 'get_lti_1p1_user_from_user_id', return_value=Mock()), \
                parse_body, \
                patch('lti_consumer.outcomes.verify_oauth_body_signature', return_value=True):
            response = self.xblock.outcome_service_handler(make_request('', 'POST'))

        self.assertEqual(response.status_code, 200)
        max_score.assert_called_once()
        self.assertEqual(set_score.call_args[0][2], 5)

    def test_the_outcome_handler_uses_the_resolved_deadline_setting(self):
        """
        Basic Outcomes uses the caller branch's deadline setting, not the block's field.
        """
        self.xblock.accept_grades_past_due = True
        self.xblock.placement_overrides = {'accept_grades_past_due': False}
        self.xblock.save()

        with patch.object(LtiConsumerXBlock, 'is_past_due', return_value=True):
            response = self.xblock.outcome_service_handler(make_request('', 'POST'))

        self.assertEqual(response.status_code, 200)
        self.assertIn('Grade is past due', response.text)

    def test_the_outcome_handler_uses_the_registration_deadline_default(self):
        """
        Without an override, the registration's own deadline default decides, so the
        block's field cannot change grading for a reusable placement.
        """
        self.xblock.accept_grades_past_due = False
        self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            accept_grades_after_due_date=True,
        )

        with patch.object(LtiConsumerXBlock, 'is_past_due', return_value=True), \
                patch('lti_consumer.outcomes.OutcomeService.handle_request', return_value='<xml/>') as handle:
            response = self.xblock.outcome_service_handler(make_request('', 'POST'))

        self.assertEqual(response.status_code, 200)
        handle.assert_called_once()

    def test_the_outcome_handler_denies_a_past_due_grade_under_the_registration_default(self):
        """
        The outcome path agrees with the result service: the inherited registration
        default that disallows late grades rejects a past-due grade.
        """
        self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            accept_grades_after_due_date=False,
        )

        with patch.object(LtiConsumerXBlock, 'is_past_due', return_value=True):
            response = self.xblock.outcome_service_handler(make_request('', 'POST'))

        self.assertEqual(response.status_code, 200)
        self.assertIn('Grade is past due', response.text)

    def test_the_outcome_handler_denies_a_lti_1p3_registration(self):
        """
        A placement resolved to LTI 1.3 fails closed instead of reading 1.1 credentials.

        The 1.3 consumer has no oauth_secret, so the handler must never reach the outcome
        service with it.
        """
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P3)

        with patch('lti_consumer.outcomes.OutcomeService.handle_request') as mock_handle_request:
            response = self.xblock.outcome_service_handler(make_request('', 'POST'))

        self.assertEqual(response.status_code, 404)
        mock_handle_request.assert_not_called()

    def test_the_outcome_handler_denies_an_unbound_placement(self):
        """
        A placement that resolves no registration fails closed with a 404.
        """
        self.xblock.reusable_configuration_id = ''
        self.xblock.save()

        with patch('lti_consumer.outcomes.OutcomeService.handle_request') as mock_handle_request:
            response = self.xblock.outcome_service_handler(make_request('', 'POST'))

        self.assertEqual(response.status_code, 404)
        mock_handle_request.assert_not_called()

    def test_the_outcome_handler_builds_one_consumer_and_the_service_reuses_it(self):
        """
        One branch resolution decides the version, one consumer is built, and Basic
        Outcomes verifies with that consumer's secret instead of resolving and building
        again.
        """
        with patch(
            'lti_consumer.resolver.resolve',
            wraps=resolve,
        ) as resolve_mock, patch.object(
            LtiConfiguration,
            'get_lti_consumer',
            autospec=True,
            side_effect=LtiConfiguration.get_lti_consumer,
        ) as get_lti_consumer, patch(
            'lti_consumer.outcomes.parse_grade_xml_body',
            return_value=('msg-id', 'sourced-id', 0.5, 'replaceResultRequest'),
        ), patch(
            'lti_consumer.outcomes.verify_oauth_body_signature',
            side_effect=ValueError('bad signature'),
        ) as verify_oauth:
            response = self.xblock.outcome_service_handler(make_request('', 'POST'))

        self.assertEqual(response.status_code, 200)
        resolve_mock.assert_called_once()
        get_lti_consumer.assert_called_once()
        # The secret verified with is the registration's, read from the consumer the
        # handler built, so the service did not resolve and build a second one.
        self.assertEqual(verify_oauth.call_args[0][1], 'test-secret')

    def test_the_outcome_handler_builds_nothing_for_a_lti_1p3_registration(self):
        """
        The one resolution decides the version before any build, so a 1.3 registration is
        denied without constructing a consumer or provisioning its services.
        """
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P3)

        with patch(
            'lti_consumer.resolver.resolve',
            wraps=resolve,
        ) as resolve_mock, patch.object(
            LtiConfiguration,
            'get_lti_consumer',
            autospec=True,
        ) as get_lti_consumer:
            response = self.xblock.outcome_service_handler(make_request('', 'POST'))

        self.assertEqual(response.status_code, 404)
        resolve_mock.assert_called_once()
        get_lti_consumer.assert_not_called()

    def test_the_outcome_callback_uses_the_published_selection_not_the_draft(self):
        """
        Basic Outcomes answers from the published branch, never a draft selection.

        A preview or a draft-preferred host hands this handler a draft block. A tool signs
        with the credentials the published placement shows, so the draft's provider must not
        be the one that verifies the request. The result service shares this resolution.
        """
        LtiConfiguration.objects.filter(location=self.xblock.scope_ids.usage_id).delete()
        self.xblock.config_type = 'external'
        self.xblock.external_config = 'draft:provider'
        self.xblock.reusable_configuration_id = ''
        LtiConfiguration.objects.create(
            location=self.xblock.scope_ids.usage_id,
            version=LtiConfiguration.LTI_1P1,
            config_store=LtiConfiguration.CONFIG_EXTERNAL,
            external_id='draft:provider',
        )
        published = make_xblock('lti_consumer', LtiConsumerXBlock, {})
        published.config_type = 'external'
        published.external_config = 'published:provider'
        providers = {
            'published:provider': {
                'lti_1p1_launch_url': 'http://published.example/launch',
                'lti_1p1_client_key': 'published-key',
                'lti_1p1_client_secret': 'published-secret',
            },
            'draft:provider': {
                'lti_1p1_launch_url': 'http://draft.example/launch',
                'lti_1p1_client_key': 'draft-key',
                'lti_1p1_client_secret': 'draft-secret',
            },
        }
        self._published_block_patch.return_value = published

        with patch(
            'lti_consumer.models.get_external_config_from_filter',
            side_effect=lambda context, config_id: providers.get(config_id, {}),
        ) as provider, patch('lti_consumer.lti_xblock.OutcomeService') as outcome_service:
            outcome_service.return_value.handle_request.return_value = ''
            response = self.xblock.outcome_service_handler(make_request('', 'POST'))

        self.assertEqual(response.status_code, 200)
        self.assertTrue(provider.call_args_list)
        self.assertTrue(
            all(call.args == ({}, 'published:provider') for call in provider.call_args_list),
        )
        consumer = outcome_service.call_args.args[1]
        self.assertEqual(consumer.oauth_key, 'published-key')
        self.assertEqual(consumer.oauth_secret, 'published-secret')


class TestResultServiceHandler(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock.result_service_handler()
    """

    def setUp(self):
        super().setUp()
        self.lti_provider_key = 'test'
        self.lti_provider_secret = 'secret'
        self.xblock.accept_grades_past_due = True
        # The placement resolves a real LTI 1.1 registration; the handler builds that
        # placement's consumer from the single resolution it made, so the build is the
        # seam under test. The mock keeps the 1.1 consumer's interface.
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1)
        self.mock_lti_consumer = Mock(spec=LtiConsumer1p1)
        consumer_patcher = patch.object(
            LtiConfiguration,
            'get_lti_consumer',
            autospec=True,
            return_value=self.mock_lti_consumer,
        )
        self.addCleanup(consumer_patcher.stop)
        self._consumer_patch = consumer_patcher.start()

        mock_user = Mock()
        mock_id = PropertyMock(return_value=1)
        type(mock_user).id = mock_id
        self.xblock.get_lti_1p1_user_from_user_id = Mock(return_value=mock_user)

    @override_settings(DEBUG=True)
    @patch('lti_consumer.lti_xblock.log_authorization_header')
    def test_runtime_debug_true(self, mock_log_auth_header):
        """
        Test `log_authorization_header` is called when settings.DEBUG is True
        """
        self.mock_lti_consumer.oauth_key = self.lti_provider_key
        self.mock_lti_consumer.oauth_secret = self.lti_provider_secret

        request = make_request('', 'GET')
        self.xblock.result_service_handler(request)

        mock_log_auth_header.assert_called_with(request, self.lti_provider_key, self.lti_provider_secret)

    @patch('lti_consumer.lti_xblock.log_authorization_header')
    def test_runtime_debug_false(self, mock_log_auth_header):
        """
        Test `log_authorization_header` is not called when settings.DEBUG is False
        """
        self.xblock.result_service_handler(make_request('', 'GET'))

        assert not mock_log_auth_header.called

    def test_a_past_due_grade_is_denied_by_the_registration_deadline_default(self):
        """
        The inherited registration default denies late grades, so a past-due callback
        returns 404 even when the block's own field still accepts them.
        """
        self.xblock.accept_grades_past_due = True
        self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            accept_grades_after_due_date=False,
        )

        with patch.object(LtiConsumerXBlock, 'is_past_due', return_value=True):
            response = self.xblock.result_service_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 404)

    def test_an_on_time_grade_is_accepted_when_the_registration_denies_late_grades(self):
        """
        Only a past-due callback is denied; the bound method is called rather than tested
        for truthiness, so an on-time grade survives a denying registration default.
        """
        self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            accept_grades_after_due_date=False,
        )

        with patch.object(LtiConsumerXBlock, 'is_past_due', return_value=False), \
                patch('lti_consumer.lti_1p1.consumer.LtiConsumer1p1.verify_result_headers', Mock(return_value=True)), \
                patch('lti_consumer.lti_xblock.parse_handler_suffix', return_value=FAKE_USER_ID), \
                patch.object(LtiConsumerXBlock, '_result_service_get', return_value={}) as result_get:
            response = self.xblock.result_service_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 200)
        result_get.assert_called_once()

    @patch('lti_consumer.lti_1p1.consumer.LtiConsumer1p1.verify_result_headers', Mock(return_value=True))
    @patch('lti_consumer.lti_xblock.parse_handler_suffix')
    @patch('lti_consumer.lti_xblock.parse_result_json', Mock(return_value=(1, 'comment')))
    def test_put_result_reuses_the_snapshotted_max_score(self, mock_parse_suffix):
        """
        A PUT publishes against the maximum resolved once for this request, so grading is
        never resolved a second time after the branch snapshot was taken.
        """
        mock_parse_suffix.return_value = FAKE_USER_ID
        self.mock_lti_consumer.put_result.return_value = {}

        with patch.object(LtiConsumerXBlock, 'max_score', return_value=10) as max_score, \
                patch.object(LtiConsumerXBlock, 'set_user_module_score') as set_score:
            response = self.xblock.result_service_handler(make_request('{}', 'PUT'))

        self.assertEqual(response.status_code, 200)
        max_score.assert_called_once()
        self.assertEqual(set_score.call_args[0][2], 10)

    def test_accept_grades_past_due_override_denies_a_past_due_grade(self):
        """
        The deadline setting is the caller branch's: an explicit override that stops
        accepting late grades denies the callback even when the block still accepts them.
        """
        self.xblock.accept_grades_past_due = True
        self.xblock.placement_overrides = {'accept_grades_past_due': False}
        self.xblock.save()

        with patch.object(LtiConsumerXBlock, 'is_past_due', return_value=True):
            response = self.xblock.result_service_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 404)

    def test_accept_grades_past_due_registration_default_allows_a_past_due_grade(self):
        """
        The registration's own deadline default is used when the placement does not
        override it, so the block's field cannot change grading for a reusable placement.
        """
        self.xblock.accept_grades_past_due = False
        self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            accept_grades_after_due_date=True,
        )

        with patch.object(LtiConsumerXBlock, 'is_past_due', return_value=True), \
                patch('lti_consumer.lti_1p1.consumer.LtiConsumer1p1.verify_result_headers', Mock(return_value=True)), \
                patch('lti_consumer.lti_xblock.parse_handler_suffix', return_value=FAKE_USER_ID), \
                patch.object(LtiConsumerXBlock, '_result_service_get', return_value={}) as result_get:
            response = self.xblock.result_service_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 200)
        result_get.assert_called_once()

    @patch('lti_consumer.lti_1p1.consumer.LtiConsumer1p1.verify_result_headers', Mock(return_value=True))
    @patch('lti_consumer.lti_xblock.parse_handler_suffix')
    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.is_past_due')
    def test_accept_grades_past_due_true_and_is_past_due_true(self, mock_is_past_due, mock_parse_suffix):
        """
        Test 200 response returned when `accept_grades_past_due` is True and `is_past_due` is True
        """
        mock_is_past_due.return_value = True
        mock_parse_suffix.return_value = FAKE_USER_ID
        self.mock_lti_consumer.get_result.return_value = {}
        response = self.xblock.result_service_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 200)

    @patch('lti_consumer.lti_xblock.parse_handler_suffix')
    def test_parse_suffix_raises_error(self, mock_parse_suffix):
        """
        Test 404 response returned when the user id cannot be parsed from the request path suffix
        """
        mock_parse_suffix.side_effect = LtiError()
        response = self.xblock.result_service_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 404)

    @patch('lti_consumer.lti_xblock.parse_handler_suffix')
    def test_verify_headers_raises_error(self, mock_parse_suffix):
        """
        Test 401 response returned when `verify_result_headers` raises LtiError
        """
        mock_parse_suffix.return_value = FAKE_USER_ID
        self.mock_lti_consumer.verify_result_headers.side_effect = LtiError()
        response = self.xblock.result_service_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 401)

    @patch('lti_consumer.lti_1p1.consumer.LtiConsumer1p1.verify_result_headers', Mock(return_value=True))
    @patch('lti_consumer.lti_xblock.parse_handler_suffix')
    def test_bad_user_id(self, mock_parse_suffix):
        """
        Test 404 response returned when a user cannot be found
        """
        mock_parse_suffix.return_value = FAKE_USER_ID
        self.xblock.get_lti_1p1_user_from_user_id.return_value = None

        response = self.xblock.result_service_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 404)

    @patch('lti_consumer.lti_1p1.consumer.LtiConsumer1p1.verify_result_headers', Mock(return_value=True))
    @patch('lti_consumer.lti_xblock.parse_handler_suffix')
    def test_bad_request_method(self, mock_parse_suffix):
        """
        Test 404 response returned when the request contains an unsupported method
        """
        mock_parse_suffix.return_value = FAKE_USER_ID
        response = self.xblock.result_service_handler(make_request('', 'POST'))

        self.assertEqual(response.status_code, 404)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock._result_service_get')
    @patch('lti_consumer.lti_1p1.consumer.LtiConsumer1p1.verify_result_headers', Mock(return_value=True))
    @patch('lti_consumer.lti_xblock.parse_handler_suffix')
    def test_get_result_raises_error(self, mock_parse_suffix, mock_result_service_get):
        """
        Test 404 response returned when the LtiConsumerXBlock._result_service_* methods raise an exception
        """
        mock_parse_suffix.return_value = FAKE_USER_ID
        mock_result_service_get.side_effect = LtiError()
        response = self.xblock.result_service_handler(make_request('', 'GET'))

        self.assertEqual(response.status_code, 404)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock._result_service_get')
    @patch('lti_consumer.lti_1p1.consumer.LtiConsumer1p1.verify_result_headers', Mock(return_value=True))
    @patch('lti_consumer.lti_xblock.parse_handler_suffix')
    def test_result_service_get_called(self, mock_parse_suffix, mock_result_service_get):
        """
        Test 200 response and LtiConsumerXBlock._result_service_get is called on a GET request
        """
        mock_parse_suffix.return_value = FAKE_USER_ID
        mock_result_service_get.return_value = {}
        response = self.xblock.result_service_handler(make_request('', 'GET'))

        assert mock_result_service_get.called
        self.assertEqual(response.status_code, 200)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock._result_service_put')
    @patch('lti_consumer.lti_1p1.consumer.LtiConsumer1p1.verify_result_headers', Mock(return_value=True))
    @patch('lti_consumer.lti_xblock.parse_handler_suffix')
    def test_result_service_put_called(self, mock_parse_suffix, mock_result_service_put):
        """
        Test 200 response and LtiConsumerXBlock._result_service_put is called on a PUT request
        """
        mock_parse_suffix.return_value = FAKE_USER_ID
        mock_result_service_put.return_value = {}
        response = self.xblock.result_service_handler(make_request('', 'PUT'))

        assert mock_result_service_put.called
        self.assertEqual(response.status_code, 200)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock._result_service_delete')
    @patch('lti_consumer.lti_1p1.consumer.LtiConsumer1p1.verify_result_headers', Mock(return_value=True))
    @patch('lti_consumer.lti_xblock.parse_handler_suffix')
    def test_result_service_delete_called(self, mock_parse_suffix, mock_result_service_delete):
        """
        Test 200 response and LtiConsumerXBlock._result_service_delete is called on a DELETE request
        """
        mock_parse_suffix.return_value = FAKE_USER_ID
        mock_result_service_delete.return_value = {}
        response = self.xblock.result_service_handler(make_request('', 'DELETE'))

        assert mock_result_service_delete.called
        self.assertEqual(response.status_code, 200)

    def test_consumer_get_result_called(self):
        """
        Test runtime calls rebind_noauth_module_to_user and LtiConsumer.get_result is called on a GET request
        """
        mock_runtime = self.xblock.runtime = Mock()
        mock_lti_consumer = Mock()
        mock_user = Mock()
        mock_rebind_user_service = Mock()
        mock_runtime.service.return_value = mock_rebind_user_service

        self.xblock._result_service_get(mock_lti_consumer, mock_user)  # pylint: disable=protected-access

        mock_rebind_user_service.rebind_noauth_module_to_user.assert_called_with(self.xblock, mock_user)
        mock_lti_consumer.get_result.assert_called_with()

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.module_score', PropertyMock(return_value=0.5))
    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.score_comment', PropertyMock(return_value='test'))
    def test_consumer_get_result_called_with_score_details(self):
        """
        Test LtiConsumer.get_result is called with module_score and score_comment on a GET request with a module_score
        """
        mock_lti_consumer = Mock()
        mock_user = Mock()

        self.xblock._result_service_get(mock_lti_consumer, mock_user)  # pylint: disable=protected-access

        mock_lti_consumer.get_result.assert_called_with(0.5, 'test')

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.module_score', PropertyMock(return_value=0))
    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.score_comment', PropertyMock(return_value='test'))
    def test_consumer_get_result_called_with_zero_score(self):
        """
        Test LtiConsumer.get_result is called with a `module_score` of 0, so a learner scored
        zero is reported as graded 0 rather than ungraded.
        """
        mock_lti_consumer = Mock()
        mock_user = Mock()

        self.xblock._result_service_get(mock_lti_consumer, mock_user)  # pylint: disable=protected-access

        mock_lti_consumer.get_result.assert_called_with(0, 'test')

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.clear_user_module_score', Mock(return_value=True))
    @patch('lti_consumer.lti_xblock.parse_result_json')
    def test_consumer_put_result_called(self, mock_parse_result_json):
        """
        Test parse_result_json and LtiConsumer.put_result is called on a PUT request
        """
        mock_parse_result_json.return_value = (None, None)
        mock_lti_consumer = Mock()
        mock_user = Mock()

        self.xblock._result_service_put(mock_lti_consumer, mock_user, '')  # pylint: disable=protected-access

        assert mock_parse_result_json.called
        assert mock_lti_consumer.put_result.called

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.clear_user_module_score')
    @patch('lti_consumer.lti_xblock.parse_result_json', Mock(return_value=(None, None)))
    def test_clear_user_module_score_called_when_no_score_available(self, mock_clear_user_module_score):
        """
        Test LtiConsumerXBlock.clear_user_module_score is called on a PUT request with no score
        """
        mock_lti_consumer = Mock()
        mock_user = Mock()
        self.xblock._result_service_put(mock_lti_consumer, mock_user, '')  # pylint: disable=protected-access

        mock_clear_user_module_score.assert_called_with(mock_user)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.set_user_module_score')
    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.max_score', Mock(return_value=10))
    @patch('lti_consumer.lti_xblock.parse_result_json', Mock(return_value=(1, 'comment')))
    def test_set_user_module_score_called_when_score_available(self, mock_set_user_module_score):
        """
        Test LtiConsumerXBlock.set_user_module_score is called on a PUT request with a score
        """
        mock_lti_consumer = Mock()
        mock_user = Mock()
        self.xblock._result_service_put(mock_lti_consumer, mock_user, '')  # pylint: disable=protected-access

        mock_set_user_module_score.assert_called_with(mock_user, 1, 10, 'comment')

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.clear_user_module_score')
    def test_consumer_delete_result_called(self, mock_clear_user_module_score):
        """
        Test LtiConsumerXBlock.clear_user_module_score is called on a PUT request with no score
        """
        mock_lti_consumer = Mock()
        mock_user = Mock()
        self.xblock._result_service_delete(mock_lti_consumer, mock_user)  # pylint: disable=protected-access

        mock_clear_user_module_score.assert_called_with(mock_user)
        assert mock_lti_consumer.delete_result.called

    def test_get_outcome_service_url_with_default_parameter(self):
        """
        Test `get_outcome_service_url` with default parameter
        """
        handler_url = 'http://localhost:8005/outcome_service_handler'
        self.xblock.runtime.handler_url = Mock(return_value=f"{handler_url}/?")
        url = self.xblock.get_outcome_service_url()

        self.xblock.runtime.handler_url.assert_called_with(self.xblock, 'outcome_service_handler', thirdparty=True)
        self.assertEqual(url, handler_url)

    def test_get_outcome_service_url_with_service_name_grade_handler(self):
        """
        Test `get_outcome_service_url` calls service name grade_handler
        """
        handler_url = 'http://localhost:8005/outcome_service_handler'
        self.xblock.runtime.handler_url = Mock(return_value=f"{handler_url}/?")
        url = self.xblock.get_outcome_service_url('grade_handler')

        self.xblock.runtime.handler_url.assert_called_with(self.xblock, 'outcome_service_handler', thirdparty=True)
        self.assertEqual(url, handler_url)

    def test_get_outcome_service_url_with_service_name_lti_2_0_result_rest_handler(self):
        """
        Test `get_outcome_service_url` calls with service name lti_2_0_result_rest_handler
        """
        handler_url = 'http://localhost:8005/result_service_handler'
        self.xblock.runtime.handler_url = Mock(return_value=f"{handler_url}/?")
        url = self.xblock.get_outcome_service_url('lti_2_0_result_rest_handler')

        self.xblock.runtime.handler_url.assert_called_with(self.xblock, 'result_service_handler', thirdparty=True)
        self.assertEqual(url, handler_url)


class TestMaxScore(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock.max_score()
    """

    def test_max_score_when_scored(self):
        """
        Test `max_score` when has_score is True
        """
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, enable_grading=True, grade_weight=1.0)

        self.assertEqual(self.xblock.max_score(), 1.0)

    def test_max_score_when_not_scored(self):
        """
        Test `max_score` when has_score is False
        """
        self.xblock.has_score = False
        self.xblock.weight = 1.0

        self.assertIsNone(self.xblock.max_score())

    def test_max_score_uses_the_registration_grading_settings(self):
        """
        A reusable placement's maximum is the registration's weight, not the block's field.
        """
        self.xblock.has_score = False
        self.xblock.weight = 9.0
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, enable_grading=True, grade_weight=2.5)

        self.assertEqual(self.xblock.max_score(), 2.5)

    def test_max_score_uses_explicit_placement_overrides(self):
        """
        An explicit override decides by presence: turning grading off makes the component
        ungraded even though the registration enables grading.
        """
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, enable_grading=True, grade_weight=2.5)
        self.xblock.placement_overrides = {'has_score': False}
        self.xblock.save()

        self.assertIsNone(self.xblock.max_score())

    def test_max_score_is_ungraded_for_an_unbound_placement(self):
        """
        The gradebook reads max_score without a launch: an unbound placement must not raise,
        and it has no authoritative grading settings, so it is reported ungraded rather
        than falling back to the block's own fields.
        """
        self.xblock.has_score = True
        self.xblock.weight = 0.5

        self.assertIsNone(self.xblock.max_score())

    def test_max_score_is_ungraded_for_an_unusable_registration(self):
        """
        A registration that cannot resolve does not break a gradebook read either; with no
        authoritative settings the component is reported ungraded.
        """
        self.xblock.has_score = True
        self.xblock.weight = 0.5
        self.bind_placement(version=None)

        self.assertIsNone(self.xblock.max_score())

    def test_max_score_resolves_settings_without_reading_the_row_or_building_a_consumer(self):
        """
        A gradebook read is settings-only: one registration SELECT, no service row read and
        no consumer build, so it cannot provision AGS or an LTI 1.3 consumer.
        """
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P3, enable_grading=True, grade_weight=4.0)

        with patch.object(LtiConfiguration, 'get_lti_consumer', autospec=True) as get_lti_consumer, \
                patch('lti_consumer.api.get_placement_configuration') as get_placement, \
                CaptureQueriesContext(connection) as captured:
            self.assertEqual(self.xblock.max_score(), 4.0)

        get_lti_consumer.assert_not_called()
        get_placement.assert_not_called()
        self.assertEqual(len(captured.captured_queries), 1, captured.captured_queries)
        self.assertIn('reusablelticonfiguration', captured.captured_queries[0]['sql'].lower())

    def test_max_score_for_an_external_placement_needs_no_provider_or_database_read(self):
        """
        External grading is the block's own fields, so a gradebook read touches neither the
        provider filter nor the database.
        """
        self.xblock.config_type = 'external'
        self.xblock.external_config = 'test:external'
        self.xblock.has_score = True
        self.xblock.weight = 3

        with patch('lti_consumer.models.get_external_config_from_filter') as provider, \
                CaptureQueriesContext(connection) as captured:
            self.assertEqual(self.xblock.max_score(), 3)

        provider.assert_not_called()
        self.assertEqual(captured.captured_queries, [])


class TestResolvedGradingFields(TestLtiConsumerXBlock):
    """
    Grading field reads as edx-platform makes them.

    edx-platform collects has_score and weight by plain attribute access, gates max_score
    collection on has_score and weights scores by the collected weight. These tests call the
    same reads on a real block and placement.
    """

    def test_grading_attribute_reads_are_the_registration_settings(self):
        """
        A read answers with the registration's grading settings, not the block's own copies,
        and resolves settings only.
        """
        self.xblock.has_score = False
        self.xblock.weight = 9.0
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, enable_grading=True, grade_weight=2.5)

        with self.assertNumQueries(1):
            self.assertTrue(getattr(self.xblock, 'has_score', False))
        with self.assertNumQueries(1):
            self.assertEqual(getattr(self.xblock, 'weight', None), 2.5)

        self.assertEqual(self.xblock.max_score(), 2.5)

    def test_the_collection_seam_sees_the_effective_value(self):
        """
        edx-platform collects has_score and weight with hasattr() and getattr(), so a grade
        calculation reads the effective value.
        """
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, enable_grading=True, grade_weight=2.5)

        collected = {}
        for field_name in ('has_score', 'weight'):
            self.assertTrue(hasattr(self.xblock, field_name))
            collected[field_name] = getattr(self.xblock, field_name)

        self.assertEqual(collected, {'has_score': True, 'weight': 2.5})

    def test_falsy_grading_overrides_are_reported_as_overrides(self):
        """An explicit override decides by presence: grading off and a zero weight are values."""
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, enable_grading=True, grade_weight=2.5)
        self.xblock.placement_overrides = {'has_score': False, 'weight': 0}
        self.xblock.save()

        self.assertIs(self.xblock.has_score, False)
        self.assertEqual(self.xblock.weight, 0.0)
        self.assertIsNone(self.xblock.max_score())

    def test_an_external_placement_reads_its_authored_grading_fields(self):
        """External placements keep their own grading fields, with no provider or database read."""
        self.xblock.config_type = 'external'
        self.xblock.external_config = 'test:external'
        self.xblock.has_score = True
        self.xblock.weight = 3

        with patch('lti_consumer.models.get_external_config_from_filter') as provider, \
                self.assertNumQueries(0):
            self.assertIs(self.xblock.has_score, True)
            self.assertEqual(self.xblock.weight, 3.0)

        provider.assert_not_called()

    def test_an_unbound_placement_reads_not_scorable(self):
        """A gradebook read of an unbound placement reports not scorable and never raises."""
        self.xblock.has_score = True
        self.xblock.weight = 0.5

        self.assertIs(self.xblock.has_score, False)
        self.assertEqual(self.xblock.weight, 0.0)
        self.assertIsNone(self.xblock.max_score())

    def test_each_branch_reads_its_own_overrides(self):
        """Two branches of one placement read their own authored overrides."""
        _placement, configuration = self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            enable_grading=True,
            grade_weight=5,
        )
        self.xblock.placement_overrides = {'has_score': False}
        self.xblock.save()
        published = make_xblock('lti_consumer', LtiConsumerXBlock, {})
        published.reusable_configuration_id = str(configuration.passport_id)
        published.save()

        self.assertIs(self.xblock.has_score, False)
        self.assertIs(published.has_score, True)
        self.assertEqual(published.weight, 5.0)

    def test_a_changed_registration_default_is_read_on_the_next_read(self):
        """A changed registration default is visible on the next read: nothing is cached."""
        _placement, configuration = self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            enable_grading=False,
            grade_weight=2.5,
        )
        self.assertIs(self.xblock.has_score, False)
        self.assertEqual(self.xblock.weight, 2.5)

        ReusableLtiConfiguration.objects.filter(pk=configuration.pk).update(
            enable_grading=True,
            grade_weight=7.0,
        )

        self.assertIs(self.xblock.has_score, True)
        self.assertEqual(self.xblock.weight, 7.0)
        self.assertEqual(self.xblock.max_score(), 7.0)

    def test_a_passed_resolution_is_not_resolved_again(self):
        """A caller that already resolved its branch costs no further read."""
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, enable_grading=True, grade_weight=2.5)
        resolved = resolve(self.xblock)

        with self.assertNumQueries(0):
            self.assertEqual(self.xblock.max_score(resolved), 2.5)

    def test_an_external_branch_is_not_resolved_again(self):
        """An external snapshot serves grading from the authored fields without resolving."""
        self.xblock.config_type = 'external'
        self.xblock.external_config = 'test:external'
        self.xblock.has_score = True
        self.xblock.weight = 3
        resolved = resolve(self.xblock)

        with patch('lti_consumer.resolver.resolve') as resolver, \
                patch('lti_consumer.models.get_external_config_from_filter') as provider:
            self.assertEqual(self.xblock.max_score(resolved), 3)
            self.assertIs(self.xblock._get_effective_setting(resolved, 'has_score'), True)  # pylint: disable=protected-access
            self.assertEqual(self.xblock._get_effective_setting(resolved, 'weight'), 3)  # pylint: disable=protected-access

        resolver.assert_not_called()
        provider.assert_not_called()

    def test_a_storage_read_keeps_the_authored_value(self):
        """Storage, export and Studio read the authored value, not the resolved one."""
        self.xblock.has_score = False
        self.xblock.weight = 9.0
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, enable_grading=True, grade_weight=2.5)

        self.assertIs(self.xblock.has_score, True)
        self.assertEqual(self.xblock.weight, 2.5)
        self.assertIs(read_authored(self.xblock, 'has_score'), False)
        self.assertEqual(read_authored(self.xblock, 'weight'), 9.0)


class TestSetScore(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock.set_user_module_score() and LtiConsumerXBlock.clear_user_module_score()
    """

    def test_rebind_called(self):
        """
        Test that `rebind_noauth_module_to_user` service is called
        """
        mock_rebind_user_service = Mock()
        self.xblock.runtime.service = Mock()
        self.xblock.runtime.service.return_value = mock_rebind_user_service
        user = Mock(user_id=FAKE_USER_ID)
        self.xblock.set_user_module_score(user, 0.92, 1.0, 'Great Job!')

        mock_rebind_user_service.rebind_noauth_module_to_user.assert_called_with(self.xblock, user)

    def test_publish_grade_event_called(self):
        """
        Test that `runtime.publish` is called
        """
        user = Mock(id=FAKE_USER_ID)
        score = 0.92
        max_score = 1.0
        self.xblock.set_user_module_score(user, score, max_score)

        self.xblock.runtime.publish.assert_called_with(self.xblock, 'grade', {
            'value': score,
            'max_value': max_score,
            'user_id': FAKE_USER_ID
        })

    def test_score_is_none(self):
        """
        Test when score parameter is None
        """
        max_score = 1.0
        user = Mock(id=FAKE_USER_ID)
        self.xblock.set_user_module_score(user, None, max_score)

        self.assertEqual(self.xblock.module_score, None)

    def test_max_score_is_none(self):
        """
        Test when max_score parameter is None
        """
        user = Mock(id=FAKE_USER_ID)
        self.xblock.set_user_module_score(user, 0.92, None)

        self.assertEqual(self.xblock.module_score, None)

    def test_score_and_max_score_populated(self):
        """
        Test when both score and max_score parameters are not None
        """
        user = Mock(id=FAKE_USER_ID)
        score = 0.92
        max_score = 1.0
        self.xblock.set_user_module_score(user, score, max_score)

        self.assertEqual(self.xblock.module_score, score * max_score)

    def test_no_comment_param(self):
        """
        Test when no comment parameter is passed
        """
        self.xblock.set_user_module_score(Mock(), 0.92, 1.0)

        self.assertEqual(self.xblock.score_comment, '')

    def test_comment_param(self):
        """
        Test when comment parameter is passed
        """
        comment = 'Great Job!'
        self.xblock.set_user_module_score(Mock(), 0.92, 1.0, comment)

        self.assertEqual(self.xblock.score_comment, comment)

    @patch('lti_consumer.LtiConsumerXBlock.set_user_module_score')
    def test_clear_user_module_score(self, mock_set_user_module_score):
        """
        Test that clear_user_module_score calls set_user_module_score with params set to None
        """
        user = Mock()
        self.xblock.clear_user_module_score(user)
        mock_set_user_module_score.assert_called_with(user, None, None)


class TestParseSuffix(TestLtiConsumerXBlock):
    """
    Unit tests for parse_handler_suffix()
    """

    def test_empty_suffix(self):
        """
        Test `parse_handler_suffix` when `suffix` parameter is an empty string
        """
        with self.assertRaises(LtiError):
            parse_handler_suffix("")

    def test_suffix_no_match(self):
        """
        Test `parse_handler_suffix` when `suffix` cannot be parsed
        """
        with self.assertRaises(LtiError):
            parse_handler_suffix("bogus_path/4")

    def test_suffix_match(self):
        """
        Test `parse_handler_suffix` when `suffix` parameter can be parsed
        :return:
        """
        parsed = parse_handler_suffix(f"user/{FAKE_USER_ID}")
        self.assertEqual(parsed, FAKE_USER_ID)

    def test_suffix_match_uuid(self):
        """
        Test `parse_handler_suffix` when `suffix` is a UUID. Note that we may send UUIDs as user IDs when the
        lti_consumer.enable_external_user_id_1p1_launches CourseWaffleFlag is enabled, so we must be able to parse
        UUID user IDs.
        """
        parsed = parse_handler_suffix("user/2e9ec4fa-e1cc-4591-9f19-cf1e94454c21")
        self.assertEqual(parsed, "2e9ec4fa-e1cc-4591-9f19-cf1e94454c21")


@ddt.ddt
class TestGetContext(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock._get_context_for_template()
    """

    def setUp(self):
        super().setUp()
        # Presentation reads the placement's selected registration and service row.
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1)

    @ddt.data('lti_1p1', 'lti_1p3')
    @patch('lti_consumer.api.get_lti_1p3_content_url')
    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.get_lti_1p3_launch_data')
    def test_context_keys(self, lti_version, lti_api_patch, mock_get_lti_1p3_launch_data):
        """
        Test `_get_context_for_template` returns dict with correct keys
        """
        self.bind_placement(version=lti_version)
        context_keys = (
            'launch_url', 'lti_1p3_launch_url', 'element_id', 'element_class', 'launch_target',
            'display_name', 'form_url', 'hide_launch', 'has_score', 'weight', 'module_score',
            'comment', 'description', 'ask_to_send_username', 'ask_to_send_full_name', 'ask_to_send_email',
            'button_text', 'modal_vertical_offset', 'modal_horizontal_offset', 'modal_width',
            'accept_grades_past_due', 'lti_version',
        )

        # This test isn't testing the value of any of the above keys. Calling _get_lti_block_launch_handler raises an
        # error because the mocked XBlock location attribute does not act like a UsageKey, so mock out
        # get_lti_1p3_launch_data to avoid accessing it.
        mock_get_lti_1p3_launch_data.return_value = None
        context = self.xblock._get_context_for_template()  # pylint: disable=protected-access

        for key in context_keys:
            self.assertIn(key, context)

        if lti_version == 'lti_1p3':
            lti_api_patch.assert_called_once()

    @ddt.data('a', 'abbr', 'acronym', 'b', 'blockquote', 'code', 'em', 'i', 'li', 'ol', 'strong', 'ul', 'img')
    def test_comment_allowed_tags(self, tag):
        """
        Test that allowed tags are not escaped in context['comment']
        """
        comment = '<{0}>This is a comment</{0}>!'.format(tag)
        self.xblock.set_user_module_score(Mock(), 0.92, 1.0, comment)
        context = self.xblock._get_context_for_template()  # pylint: disable=protected-access

        self.assertIn(f'<{tag}>', context['comment'])

    def test_comment_retains_image_src(self):
        """
        Test that image tag has src and other attrs are sanitized
        """
        comment = '<img src="example.com/image.jpeg" onerror="myFunction()">'
        self.xblock.set_user_module_score(Mock(), 0.92, 1.0, comment)
        context = self.xblock._get_context_for_template()  # pylint: disable=protected-access

        self.assertIn('<img src="example.com/image.jpeg">', context['comment'])

    def test_context_correct_origin_1p1(self):
        """
        Test that the LTI 1.1 launch URL presented comes from the resolved consumer, not
        from the block's own launch_url field.
        """
        self.xblock.launch_url = 'www.block.example/never-read'

        lti_launch_url = 'www.example.org'
        mock_lti_consumer = Mock()
        type(mock_lti_consumer).lti_launch_url = PropertyMock(return_value=lti_launch_url)

        with patch.object(LtiConfiguration, 'get_lti_consumer', autospec=True, return_value=mock_lti_consumer):
            context = self.xblock._get_context_for_template()  # pylint: disable=protected-access

        self.assertEqual(context['launch_url'], lti_launch_url)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.get_lti_1p3_launch_data')
    @patch('lti_consumer.api.get_lti_1p3_content_url')
    def test_context_correct_origin_1p3(self, mock_get_lti_1p3_content_url, mock_get_lti_1p3_launch_data):
        """
        Test that the LTI 1.3 launch URL presented comes from the resolved consumer, not
        from the block's own lti_1p3_launch_url field.
        """
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P3)
        self.xblock.lti_1p3_launch_url = 'www.example.com'
        mock_get_lti_1p3_content_url.return_value = 'lti_1p3_content_url'

        lti_1p3_launch_url = 'www.example.org'
        mock_lti_consumer = Mock()
        type(mock_lti_consumer).launch_url = PropertyMock(return_value=lti_1p3_launch_url)

        # Calling _get_lti_block_launch_handler raises an error because the mocked XBlock location attribute does not
        # act like a UsageKey, so mock out get_lti_1p3_launch_data to avoid accessing it.
        mock_get_lti_1p3_launch_data.return_value = None

        with patch.object(LtiConfiguration, 'get_lti_consumer', autospec=True, return_value=mock_lti_consumer):
            context = self.xblock._get_context_for_template()  # pylint: disable=protected-access

        self.assertEqual(context['lti_1p3_launch_url'], lti_1p3_launch_url)

    @ddt.idata(product([True, False], [True, False], [True, False], [True, False]))
    @ddt.unpack
    def test_context_pii_sharing(
        self,
        pii_sharing_enabled,
        ask_to_send_username,
        ask_to_send_full_name,
        ask_to_send_email
    ):
        """
        Test that the values for context keys ask_to_send_username, 'ask_to_send_full_name', and ask_to_send_email
        are the values of thecorresponding XBlock fields only when PII sharing is enabled.
        Otherwise, they should always be False.
        """
        self.xblock.get_pii_sharing_enabled = Mock(return_value=pii_sharing_enabled)
        # The registration owns the PII selections; the block's legacy fields are set to
        # the opposite and must never be rendered.
        self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P1,
            pii_share_username=ask_to_send_username,
            pii_share_full_name=ask_to_send_full_name,
            pii_share_email=ask_to_send_email,
        )
        self.xblock.ask_to_send_username = not ask_to_send_username
        self.xblock.ask_to_send_full_name = not ask_to_send_full_name
        self.xblock.ask_to_send_email = not ask_to_send_email

        context = self.xblock._get_context_for_template()  # pylint: disable=protected-access

        if pii_sharing_enabled:
            self.assertEqual(context['ask_to_send_username'], ask_to_send_username)
            self.assertEqual(context['ask_to_send_full_name'], ask_to_send_full_name)
            self.assertEqual(context['ask_to_send_email'], ask_to_send_email)
        else:
            self.assertEqual(context['ask_to_send_username'], False)
            self.assertEqual(context['ask_to_send_full_name'], False)
            self.assertEqual(context['ask_to_send_email'], False)


@ddt.ddt
class TestProcessorSettings(TestLtiConsumerXBlock):
    """
    Unit tests for the adding custom LTI parameters.
    """
    settings = {
        'parameter_processors': ['lti_consumer.tests.test_utils:dummy_processor']
    }

    def test_no_processors_by_default(self):
        processors = list(self.xblock.get_parameter_processors())
        assert not processors, 'The processor list should empty by default.'

    def test_enable_processor(self):
        self.xblock.enable_processors = True
        with patch('lti_consumer.lti_xblock.LtiConsumerXBlock.get_settings', return_value=self.settings):
            processors = list(self.xblock.get_parameter_processors())
            assert len(processors) == 1, 'One processor should be enabled'
            # pylint: disable=comparison-with-callable
            assert processors[0] == test_utils.dummy_processor, 'Should load the correct function'

    def test_disabled_processors(self):
        self.xblock.enable_processors = False
        with patch('lti_consumer.lti_xblock.LtiConsumerXBlock.get_settings', return_value=self.settings):
            processors = list(self.xblock.get_parameter_processors())
            assert not processors, 'No processor should be enabled'

    @ddt.data({
        # Bad processor list
        'parameter_processors': False,
    }, {
        # Bad object path, no separator
        'parameter_processors': [
            'zzzzz',
        ],
    }, {
        # Non-existent processor
        'parameter_processors': [
            'lti_consumer.tests.test_utils:non_existent',
        ],
    })
    @patch('lti_consumer.lti_xblock.log')
    def test_faulty_configs(self, settings, mock_log):
        self.xblock.enable_processors = True
        with patch('lti_consumer.lti_xblock.LtiConsumerXBlock.get_settings', return_value=settings):
            with self.assertRaises(Exception):
                list(self.xblock.get_parameter_processors())
            assert mock_log.exception.called


class TestGetModalPositionOffset(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock._get_modal_position_offset()
    """

    def test_offset_calculation(self):
        """
        Test `_get_modal_position_offset` returns the correct value
        """
        offset = self.xblock._get_modal_position_offset(self.xblock.modal_height)  # pylint: disable=protected-access

        # modal_height defaults to 80, so offset should equal 10
        self.assertEqual(offset, 10)


@ddt.ddt
class TestLtiConsumer1p3XBlock(TestCase):
    """
    Unit tests for LtiConsumerXBlock when using an LTI 1.3 tool.
    """
    def setUp(self):
        super().setUp()

        self.xblock_attributes = {
            'lti_version': 'lti_1p3',
            'lti_1p3_launch_url': 'http://tool.example/launch',
            'lti_1p3_oidc_url': 'http://tool.example/oidc',
        }
        self.xblock = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)

        self.mock_filter_enabled_patcher = patch("lti_consumer.lti_xblock.external_config_filter_enabled")
        self.mock_database_config_enabled_patcher = patch("lti_consumer.lti_xblock.database_config_enabled")
        self.mock_external_multiple_launch_urls_enabled = patch(
            "lti_consumer.lti_xblock.external_multiple_launch_urls_enabled"
        )
        self.mock_filter_enabled = self.mock_filter_enabled_patcher.start()
        self.mock_database_config_enabled = self.mock_database_config_enabled_patcher.start()
        self.mock_external_multiple_launch_urls_enabled.start()
        self.addCleanup(self.mock_filter_enabled_patcher.stop)
        self.addCleanup(self.mock_database_config_enabled_patcher.stop)
        self.addCleanup(self.mock_external_multiple_launch_urls_enabled.stop)

        # A launchable placement resolves its published branch through the compatibility layer.
        load_block_patcher = patch('lti_consumer.plugin.compat.load_enough_xblock')
        self.addCleanup(load_block_patcher.stop)
        self._load_block_patch = load_block_patcher.start()
        self._load_block_patch.return_value = self.xblock

        # The published branch serves the same authored launch inputs by default.
        published_patcher = patch('lti_consumer.plugin.compat.load_published_xblock')
        self.addCleanup(published_patcher.stop)
        self._published_block_patch = published_patcher.start()
        self._published_block_patch.return_value = self.xblock

        # Runtime identity is an explicit, selected registration plus its service row.
        self.placement, self.configuration = make_bound_placement(
            self.xblock,
            version=ReusableLtiConfiguration.LTI_1P3,
        )

    @patch.object(LtiConsumerXBlock, 'get_parameter_processors')
    @patch('lti_consumer.lti_xblock.resolve_custom_parameter_template')
    def test_get_lti_1p3_custom_parameters(
        self,
        mock_resolve_custom_parameter_template,
        get_parameter_processors_mock,
    ):
        """
        Test that get_lti_1p3_custom_parameters returns an dictionary of custom parameters
        """
        processor_mock = Mock(return_value={'test3': 'test'}, lti_xblock_default_params={})
        get_parameter_processors_mock.return_value = [processor_mock]
        mock_resolve_custom_parameter_template.return_value = ''
        self.xblock.custom_parameters = ['test1=test', 'test2=${test}']

        self.assertDictEqual(
            self.xblock.get_lti_1p3_custom_parameters(),
            {'test1': 'test', 'test2': '', 'test3': 'test'},
        )
        get_parameter_processors_mock.assert_called_once_with(self.xblock.enable_processors)
        processor_mock.assert_called_once_with(self.xblock)
        mock_resolve_custom_parameter_template.assert_called_once_with(self.xblock, '${test}')

    @patch.object(LtiConsumerXBlock, 'get_parameter_processors')
    @patch('lti_consumer.lti_xblock.resolve_custom_parameter_template')
    @patch('lti_consumer.lti_xblock.log.exception')
    def test_get_lti_1p3_custom_parameters_with_invalid_processor(
        self,
        log_exception_mock,
        mock_resolve_custom_parameter_template,
        get_parameter_processors_mock,
    ):
        """
        Test that get_lti_1p3_custom_parameters logs error when a paramater processor fails.
        """
        processor_mock = Mock(side_effect=Exception())
        get_parameter_processors_mock.return_value = [processor_mock]
        mock_resolve_custom_parameter_template.return_value = ''
        self.xblock.custom_parameters = ['test1=test', 'test2=${test}']

        self.assertDictEqual(
            self.xblock.get_lti_1p3_custom_parameters(),
            {'test1': 'test', 'test2': ''},
        )
        get_parameter_processors_mock.assert_called_once_with(self.xblock.enable_processors)
        log_exception_mock.assert_called_once_with(
            'Error in XBlock LTI parameter processor "%s"', processor_mock,
        )
        mock_resolve_custom_parameter_template.assert_called_once_with(self.xblock, '${test}')

    @ddt.idata(product([True, False], [True, False], [True, False], [True, False]))
    @ddt.unpack
    def test_get_lti_1p3_launch_data(
        self,
        pii_sharing_enabled,
        ask_to_send_username,
        ask_to_send_full_name,
        ask_to_send_email
    ):
        """
        Test that get_lti_1p3_launch_data returns an instance of Lti1p3LaunchData with the correct data.
        """
        # Mock out the user role and external_user_id properties.
        fake_user = Mock()
        fake_user_email = 'fake_email@example.com'
        fake_username = 'fake_username'

        fake_name = 'fáke fǔll ñamë'
        full_name_mock = PropertyMock(return_value=fake_name)
        type(fake_user).full_name = full_name_mock

        fake_user.emails = [fake_user_email]
        fake_user.name = fake_name
        fake_user.opt_attrs = {
            'edx-platform.user_id': 1,
            'edx-platform.user_role': 'instructor',
            'edx-platform.is_authenticated': True,
            'edx-platform.username': fake_username,
        }

        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.xblock.runtime.service(self, 'user').get_external_user_id = Mock(return_value="external_user_id")
        # The registration owns the PII selections; the block's legacy fields are set to
        # the opposite and must never reach the launch data.
        make_bound_placement(
            self.xblock,
            version=ReusableLtiConfiguration.LTI_1P3,
            pii_share_username=ask_to_send_username,
            pii_share_full_name=ask_to_send_full_name,
            pii_share_email=ask_to_send_email,
        )
        self.xblock.ask_to_send_username = not ask_to_send_username
        self.xblock.ask_to_send_full_name = not ask_to_send_full_name
        self.xblock.ask_to_send_email = not ask_to_send_email

        # Mock out get_context_title to avoid calling into the compatability layer.
        self.xblock.get_context_title = Mock(return_value="context_title")

        # Mock out get_pii_sharing_enabled to reduce the amount of mocking we have to do.
        self.xblock.get_pii_sharing_enabled = Mock(return_value=pii_sharing_enabled)

        # Mock custom_parameters property.
        self.xblock.get_lti_1p3_custom_parameters = Mock(return_value={})

        launch_data = self.xblock.get_lti_1p3_launch_data()

        course_key = str(self.xblock.scope_ids.usage_id.course_key)

        expected_launch_data_kwargs = {
            "user_id": 1,
            "user_role": "instructor",
            "config_id": config_id_for_block(self.xblock),
            "resource_link_id": str(self.xblock.scope_ids.usage_id),
            "external_user_id": "external_user_id",
            "launch_presentation_document_target": "iframe",
            "message_type": "LtiResourceLinkRequest",
            "context_id": course_key,
            "context_type": ["course_offering"],
            "context_title": "context_title",
            "context_label": course_key,
            'custom_parameters': {},
        }

        if pii_sharing_enabled:
            if ask_to_send_username:
                expected_launch_data_kwargs["preferred_username"] = fake_username

            if ask_to_send_full_name:
                expected_launch_data_kwargs["name"] = fake_name

            if ask_to_send_email:
                expected_launch_data_kwargs["email"] = fake_user_email

        expected_launch_data = Lti1p3LaunchData(
            **expected_launch_data_kwargs
        )

        self.assertEqual(
            launch_data,
            expected_launch_data
        )
        # The same single resolution the launch data was built from decides the custom
        # parameters and the processor switch.
        self.xblock.get_lti_1p3_custom_parameters.assert_called_once()
        resolved = self.xblock.get_lti_1p3_custom_parameters.call_args[0][0]
        self.assertEqual(resolved.version, ReusableLtiConfiguration.LTI_1P3)

    def test_get_lti_1p3_custom_parameters_uses_the_resolved_list_and_switch(self):
        """
        The 1.3 custom parameters are the caller branch's effective list and processor
        switch: the block's own list and switch are not sources for a reusable placement.
        """
        self.xblock.custom_parameters = ['block=value']
        self.xblock.enable_processors = False
        self.xblock.placement_overrides = {'custom_parameters': ['registration=value'], 'enable_processors': True}
        self.xblock.save()

        with patch.object(LtiConsumerXBlock, 'get_parameter_processors', return_value=[]) as processors:
            parameters = self.xblock.get_lti_1p3_custom_parameters(resolve(self.xblock))

        self.assertEqual(parameters, {'registration': 'value'})
        processors.assert_called_once_with(True)

    def test_get_lti_1p3_custom_parameters_keeps_an_explicit_empty_list(self):
        """
        An explicit empty override list is the effective list, not a fallback to the block.
        """
        self.xblock.custom_parameters = ['block=value']
        self.xblock.placement_overrides = {'custom_parameters': []}
        self.xblock.save()

        with patch.object(LtiConsumerXBlock, 'get_parameter_processors', return_value=[]):
            parameters = self.xblock.get_lti_1p3_custom_parameters(resolve(self.xblock))

        self.assertEqual(parameters, {})

    def test_get_lti_1p3_launch_data_uses_the_resolved_custom_parameters(self):
        """
        A 1.3 launch sends the caller branch's custom parameters, not the block's list.
        """
        fake_user = Mock()
        fake_user.opt_attrs = {
            'edx-platform.user_id': 1,
            'edx-platform.user_role': 'student',
            'edx-platform.is_authenticated': True,
            'edx-platform.username': 'fake_username',
        }
        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.xblock.get_context_title = Mock(return_value='context_title')
        self.xblock.get_pii_sharing_enabled = Mock(return_value=False)
        self.xblock.custom_parameters = ['block=value']
        make_bound_placement(
            self.xblock,
            version=ReusableLtiConfiguration.LTI_1P3,
            custom_parameters=['registration=value'],
        )

        launch_data = self.xblock.get_lti_1p3_launch_data()

        self.assertEqual(launch_data.custom_parameters, {'registration': 'value'})

    @patch('lti_consumer.lti_xblock.compat.get_user_course_forum_role')
    def test_get_lti_1p3_launch_data_uses_forum_role(self, mock_get_user_course_forum_role):
        """
        Test that get_lti_1p3_launch_data uses forum role for supported non-staff users.
        """
        fake_user = Mock()
        fake_user.opt_attrs = {
            'edx-platform.user_id': 1,
            'edx-platform.user_role': 'student',
            'edx-platform.is_authenticated': True,
            'edx-platform.username': 'fake_username',
        }

        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.xblock.runtime.service(self, 'user').get_external_user_id = Mock(return_value="external_user_id")
        self.xblock.get_context_title = Mock(return_value="context_title")
        self.xblock.get_pii_sharing_enabled = Mock(return_value=False)
        self.xblock.get_lti_1p3_custom_parameters = Mock(return_value={})
        mock_get_user_course_forum_role.return_value = 'Community TA'

        launch_data = self.xblock.get_lti_1p3_launch_data()

        self.assertEqual(launch_data.user_role, 'Community TA')
        mock_get_user_course_forum_role.assert_called_once_with(
            1,
            self.xblock.scope_ids.usage_id.context_key,
        )

    @patch('lti_consumer.plugin.compat.get_course_by_id')
    def test_get_context_title(self, mock_get_course_by_id):
        """
        Test that get_context_title returns the correct context title
        """
        mock_course = Mock()
        mock_course.display_name_with_default = "DemoX"
        mock_course.display_org_with_default = "edX"

        mock_get_course_by_id.return_value = mock_course

        self.assertEqual(self.xblock.get_context_title(), "DemoX - edX")

    @patch('lti_consumer.plugin.compat.get_course_by_id')
    def test_studio_view(self, mock_get_course_by_id):
        """
        Test that the studio settings view load the custom js.
        """
        # Mock runtime services used by studio view
        mock_i18n_service = gettext.NullTranslations()
        mock_i18n_service.ugettext = mock_i18n_service.gettext

        def runtime_service_side_effect(_block, service_name):
            if service_name == 'i18n':
                return mock_i18n_service

            return None  # pragma: nocover

        self.xblock.runtime.service.side_effect = runtime_service_side_effect

        mock_course = Mock()
        mock_course.display_name_with_default = "DemoX"
        mock_course.display_org_with_default = "edX"
        mock_course.lti_passports = ["lti_passport_name:key:secret"]
        mock_get_course_by_id.return_value = mock_course

        fragment = self.xblock.studio_view({})
        self.assertEqual(fragment.js_init_fn, 'LtiConsumerXBlockInitStudio')

        normalized_content = " ".join(fragment.content.split())

        # Assert that the LTI passports are rendered in the fragment.
        self.assertIn(
            '<option value="lti_passport_name" > lti_passport_name </option>',
            normalized_content,
        )

    @patch('lti_consumer.plugin.compat.get_course_by_id')
    def test_studio_view_without_course(self, mock_get_course_by_id):
        """
        Test that the studio view is reder correctly when there is no course (e.g. in a library).
        """
        # Mock runtime services used by studio view
        mock_i18n_service = gettext.NullTranslations()
        mock_i18n_service.ugettext = mock_i18n_service.gettext

        mock_get_course_by_id.return_value = None

        def runtime_service_side_effect(_block, service_name):
            if service_name == 'i18n':
                return mock_i18n_service

            return None  # pragma: nocover

        self.xblock.runtime.service.side_effect = runtime_service_side_effect

        fragment = self.xblock.studio_view({})

        normalized_content = " ".join(fragment.content.split())

        # Assert that the lti_id field is disabled if the LTI passports is empty because we don't have a course.
        self.assertIn(
            '<select class="field-data-control" id="xb-field-edit-lti_id" name="lti_id" disabled >',
            normalized_content,
        )

    @patch('lti_consumer.plugin.compat.get_course_by_id')
    def test_studio_view_external_config_shows_effective_version(self, mock_get_course_by_id):
        """
        Test that studio_view displays the effective LTI version from
        the external config, not the raw block lti_version field.
        """
        # Mock runtime services used by studio view
        mock_i18n_service = gettext.NullTranslations()
        mock_i18n_service.ugettext = mock_i18n_service.gettext

        def runtime_service_side_effect(_block, service_name):
            if service_name == 'i18n':
                return mock_i18n_service
            return None

        self.xblock.runtime.service.side_effect = runtime_service_side_effect

        mock_course = Mock()
        mock_course.display_name_with_default = "DemoX"
        mock_course.display_org_with_default = "edX"
        mock_course.lti_passports = ["lti_passport_name:key:secret"]
        mock_get_course_by_id.return_value = mock_course

        # Configure block for external config with stale raw lti_version
        self.xblock.config_type = 'external'
        self.xblock.external_config = 'test-plugin:test-id'
        self.xblock.lti_version = 'lti_1p1'

        with patch('lti_consumer.models.get_external_config_from_filter',
                   return_value={'version': 'lti_1p3'}):
            fragment = self.xblock.studio_view({})
            normalized_content = ' '.join(fragment.content.split())

            # Effective version radio shown (sourced from external config)
            self.assertIn(
                'id="lti_version_option-lti_1p3" value="lti_1p3" checked',
                normalized_content,
            )

            # js_context carries effective version, raw fallback, and current config
            self.assertEqual(
                fragment.json_init_args['effectiveLtiVersion'],
                'lti_1p3',
            )
            self.assertEqual(
                fragment.json_init_args['rawLtiVersion'],
                'lti_1p1',
            )
            self.assertEqual(
                fragment.json_init_args['currentExternalConfig'],
                'test-plugin:test-id',
            )

    @patch('lti_consumer.plugin.compat.get_course_by_id')
    def test_studio_view_graceful_on_filter_error(self, mock_get_course_by_id):
        """
        studio_view must not crash when get_external_config_from_filter raises; it reports
        the block's authored fallback, which is what a launch would dispatch with.
        """
        mock_i18n_service = gettext.NullTranslations()
        mock_i18n_service.ugettext = mock_i18n_service.gettext

        def runtime_service_side_effect(_block, service_name):
            if service_name == 'i18n':
                return mock_i18n_service
            return None

        self.xblock.runtime.service.side_effect = runtime_service_side_effect

        mock_course = Mock()
        mock_course.display_name_with_default = "DemoX"
        mock_course.display_org_with_default = "edX"
        mock_course.lti_passports = ["lti_passport_name:key:secret"]
        mock_get_course_by_id.return_value = mock_course

        self.xblock.config_type = 'external'
        self.xblock.external_config = 'test-plugin:test-id'
        self.xblock.lti_version = 'lti_1p1'

        with patch('lti_consumer.models.get_external_config_from_filter') as mock_filter:
            mock_filter.side_effect = Exception("Filter service unavailable")
            # Must not raise.
            fragment = self.xblock.studio_view({})

        # Even with a filter failure the fragment renders. The block's own lti_version is
        # the authored fallback a launch dispatches with, and the raw stored value stays
        # available for the editor.
        self.assertEqual(fragment.json_init_args['effectiveLtiVersion'], 'lti_1p1')
        self.assertEqual(fragment.json_init_args['rawLtiVersion'], 'lti_1p1')

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.get_lti_1p3_launch_data')
    @patch('lti_consumer.api.get_lti_1p3_launch_info')
    def test_author_view(self, mock_get_launch_info, mock_lti_get_1p3_launch_data):
        """
        Test that the studio view loads LTI 1.3 view.
        """
        mock_lti_get_1p3_launch_data.return_value = None
        mock_get_launch_info.return_value = {
            'client_id': "mock-client_id",
            'keyset_url': "mock-keyset_url",
            'deployment_id': '1',
            'oidc_callback': "mock-oidc_callback",
            'token_url': "mock-token_url",
        }
        # Mock i18n service before fetching author view
        self.xblock.runtime.service.return_value = None
        response = self.xblock.author_view({})

        self.assertIn("mock-client_id", response.content)
        self.assertIn("mock-keyset_url", response.content)
        self.assertIn("mock-token_url", response.content)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.get_lti_1p3_launch_data')
    @patch('lti_consumer.api.get_lti_1p3_content_url')
    def test_student_view(self, mock_get_lti_1p3_content_url, mock_get_lti_1p3_launch_data):
        """
        Test that the student view is displayed as expected
        """
        # Mock lti data, i18n, and user services before rendering
        mock_get_lti_1p3_content_url.return_value = 'lti_1p3_content_url'
        mock_get_lti_1p3_launch_data.return_value = None
        fake_user = Mock()
        fake_user.opt_attrs = {
            'edx-platform.is_authenticated': True,
        }
        fake_user.emails = ['student@example.com']
        fake_service = Mock()
        fake_service.get_current_user = Mock(return_value=fake_user)

        def mock_service(_runtime, service_name):
            """
            Mock the user and i18n services
            """
            if service_name == 'user':
                return fake_service
            return None

        self.xblock.runtime.service = Mock(side_effect=mock_service)

        response = self.xblock.student_view({})
        self.assertEqual(response.js_init_fn, 'LtiConsumerXBlock')
        self.assertNotIn("LTI 1.3 Launches can only be performed from the LMS", response.content)

    @patch('lti_consumer.lti_xblock.LtiConsumerXBlock.get_lti_1p3_launch_data')
    @patch('lti_consumer.api.get_lti_1p3_launch_info')
    @patch('lti_consumer.api.get_lti_1p3_content_url')
    def test_student_view_for_staff(
        self,
        mock_get_lti_1p3_content_url,
        mock_get_launch_info,
        mock_get_lti_1p3_launch_data,
    ):
        """
        Test that the author view content is displayed with the student view when viewed by a staff user.
        """
        # Mock lti data, i18n, and user services before rendering
        mock_get_lti_1p3_content_url.return_value = 'lti_1p3_content_url'
        mock_get_lti_1p3_launch_data.return_value = None
        mock_get_launch_info.return_value = {
            'config_id': "mock-config_id",
            'client_id': "mock-client_id",
            'keyset_url': "mock-keyset_url",
            'deployment_id': '1',
            'oidc_callback': "mock-oidc_callback",
            'token_url': "mock-token_url",
        }
        fake_user = Mock()
        fake_user.opt_attrs = {
            'edx-platform.user_is_staff': True,
            'edx-platform.is_authenticated': True,
        }
        fake_user.emails = ['staff@example.com']
        fake_service = Mock()
        fake_service.get_current_user = Mock(return_value=fake_user)

        def mock_service(_runtime, service_name):
            """
            Mock the user and i18n services
            """
            if service_name == 'user':
                return fake_service
            return None

        self.xblock.runtime.service = Mock(side_effect=mock_service)

        # Student view with staff user shows author params
        response = self.xblock.student_view({})
        self.assertEqual(response.js_init_fn, 'LtiConsumerXBlock')
        self.assertIn("LTI 1.3 Launches can only be performed from the LMS", response.content)
        self.assertIn("mock-client_id", response.content)
        self.assertIn("mock-keyset_url", response.content)
        self.assertIn("mock-token_url", response.content)


class TestLti1p3AccessTokenEndpoint(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock Access Token endpoint when using an LTI 1.3.
    """
    def setUp(self):
        super().setUp()

        self.rsa_key_id = "1"
        # Generate RSA and save exports
        rsa_key = RSA.generate(2048)
        algo_obj = jwt.get_algorithm_by_name('RS256')
        private_key = algo_obj.prepare_key(rsa_key.export_key())
        private_jwk = json.loads(algo_obj.to_jwk(private_key))
        private_jwk['kid'] = self.rsa_key_id
        self.key = PyJWK.from_dict(private_jwk)
        self.public_key = rsa_key.public_key().export_key('PEM')

        self.xblock_attributes = {
            'lti_version': 'lti_1p3',
            'lti_1p3_launch_url': 'http://tool.example/launch',
            'lti_1p3_oidc_url': 'http://tool.example/oidc',
            # We need to set the values below because they are not automatically
            # generated until the user selects `lti_version == 'lti_1p3'` on the
            # Studio configuration view.
            'lti_1p3_tool_public_key': self.public_key,
        }
        self.xblock = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)

        # The token endpoint resolves the placement's published branch, so the published
        # block is the one this test built; building the consumer also loads the block.
        for target in (
            'lti_consumer.plugin.compat.load_published_xblock',
            'lti_consumer.plugin.compat.load_enough_xblock',
        ):
            patcher = patch(target)
            self.addCleanup(patcher.stop)
            patcher.start().return_value = self.xblock

        # Runtime identity is an explicit, selected registration plus its service row.
        self.placement, self.configuration = make_bound_placement(
            self.xblock,
            lti_1p3_tool_public_key=self.public_key.decode(),
        )

    def test_access_token_endpoint_when_using_lti_1p1(self):
        """
        Test that the LTI 1.3 access token endpoint is unavailable when using 1.1.

        The version is the selected registration's, and the published endpoint reports it:
        a placement bound to an LTI 1.1 registration is refused even when the block field
        still says 1.3.
        """
        make_bound_placement(self.xblock, version=ReusableLtiConfiguration.LTI_1P1)
        self.xblock.lti_version = 'lti_1p3'
        self.xblock.save()

        request = make_request(json.dumps({}), 'POST')
        request.content_type = 'application/json'

        response = self.xblock.lti_1p3_access_token(request)
        self.assertEqual(response.status_code, 404)
        self.assertJSONEqual(response.content, {'error': 'invalid_lti_version'})

    def test_access_token_endpoint_no_post(self):
        """
        Test that the LTI 1.3 access token endpoint is unavailable when using 1.1.
        """
        request = make_request('', 'GET')

        response = self.xblock.lti_1p3_access_token(request)
        self.assertEqual(response.status_code, 405)

    def test_access_token_missing_claims(self):
        """
        Test request with missing parameters.
        """
        request = make_request(json.dumps({}), 'POST')
        request.content_type = 'application/json'

        response = self.xblock.lti_1p3_access_token(request)
        self.assertEqual(response.status_code, 400)
        self.assertJSONEqual(response.content, {'error': 'invalid_request'})

    def test_access_token_malformed(self):
        """
        Test request with invalid JWT.
        """
        request = make_jwt_request("invalid-jwt")
        response = self.xblock.lti_1p3_access_token(request)
        self.assertEqual(response.status_code, 400)
        self.assertJSONEqual(response.content, {'error': 'invalid_grant'})

    def test_access_token_invalid_grant(self):
        """
        Test request with invalid grant.
        """
        request = make_jwt_request("invalid-jwt", grant_type="password")
        request.content_type = 'application/x-www-form-urlencoded'

        response = self.xblock.lti_1p3_access_token(request)
        self.assertEqual(response.status_code, 400)
        self.assertJSONEqual(response.content, {'error': 'unsupported_grant_type'})

    def test_access_token_invalid_client(self):
        """
        Test request with valid JWT but no matching key to check signature.
        """
        self.configuration.lti_1p3_tool_public_key = RSA.generate(2048).publickey().export_key().decode()
        self.configuration.save()

        jwt_token = create_jwt(self.key, {})
        request = make_jwt_request(jwt_token)
        response = self.xblock.lti_1p3_access_token(request)
        self.assertEqual(response.status_code, 400)
        self.assertJSONEqual(response.content, {'error': 'invalid_client'})

    def test_access_token(self):
        """
        Test request with valid JWT.
        """
        jwt_token = create_jwt(self.key, {})
        request = make_jwt_request(jwt_token)
        response = self.xblock.lti_1p3_access_token(request)
        self.assertEqual(response.status_code, 200)

    def test_access_token_constructs_the_consumer_once(self):
        """
        A token request builds the consumer once, in the shared endpoint.
        """
        with patch.object(
            LtiConfiguration,
            'get_lti_consumer',
            autospec=True,
            side_effect=LtiConfiguration.get_lti_consumer,
        ) as get_lti_consumer:
            response = self.xblock.lti_1p3_access_token(make_jwt_request(create_jwt(self.key, {})))

        self.assertEqual(response.status_code, 200)
        get_lti_consumer.assert_called_once()

    def test_access_token_denies_an_incomplete_registration(self):
        """
        A malformed stored keyset is denied by the published endpoint without writing.

        The endpoint cannot resolve a usable registration for the published branch, so it
        raises Http404 and no runtime read repairs the stored row.
        """
        ReusableLtiConfiguration.objects.filter(pk=self.configuration.pk).update(
            lti_1p3_internal_public_jwk='not-json',
        )

        with patch.object(ReusableLtiConfiguration, 'save') as save_mock:
            with self.assertRaises(Http404):
                self.xblock.lti_1p3_access_token(make_jwt_request(create_jwt(self.key, {})))
            save_mock.assert_not_called()

        self.configuration.refresh_from_db()
        self.assertEqual(self.configuration.lti_1p3_internal_public_jwk, 'not-json')

    def test_access_token_denies_an_unbound_placement(self):
        """
        A placement with no selected registration denies tokens and writes nothing.

        The published block itself selects nothing: the derived reference is not the
        selection, so the endpoint raises Http404 without consulting it.
        """
        placement = LtiConfiguration.objects.get(location=self.xblock.scope_ids.usage_id)
        placement.reusable_configuration = None
        placement.save()
        self.xblock.reusable_configuration_id = ''
        self.xblock.save()
        registrations = ReusableLtiConfiguration.objects.count()

        with patch.object(ReusableLtiConfiguration, 'save') as save_mock:
            with self.assertRaises(Http404):
                self.xblock.lti_1p3_access_token(make_jwt_request(create_jwt(self.key, {})))
            save_mock.assert_not_called()

        placement.refresh_from_db()
        self.assertIsNone(placement.reusable_configuration_id)
        self.assertEqual(ReusableLtiConfiguration.objects.count(), registrations)

    def test_access_token_succeeds_for_an_external_configuration(self):
        """
        An external configuration serves tokens from its own source, with no registration.
        """
        external_config = {
            'version': LtiConfiguration.LTI_1P3,
            'lti_1p3_client_id': 'external-client-id',
            'lti_1p3_private_key': RSA.generate(2048).export_key().decode(),
            'lti_1p3_private_key_id': 'external-key-id',
            'lti_1p3_tool_public_key': self.public_key.decode(),
        }
        self.xblock.config_type = 'external'
        self.xblock.external_config = 'test:external'
        placement = LtiConfiguration.objects.get(location=self.xblock.scope_ids.usage_id)
        placement.reusable_configuration = None
        placement.config_store = LtiConfiguration.CONFIG_EXTERNAL
        placement.external_id = 'test:external'
        placement.save()

        with patch(
            'lti_consumer.models.get_external_config_from_filter',
            return_value=external_config,
        ), patch(
            'lti_consumer.models.external_multiple_launch_urls_enabled',
            return_value=False,
        ):
            response = self.xblock.lti_1p3_access_token(make_jwt_request(create_jwt(self.key, {})))

        self.assertEqual(response.status_code, 200)
        placement.refresh_from_db()
        self.assertIsNone(placement.reusable_configuration_id)

    def test_access_token_denies_an_inactive_registration(self):
        """
        An inactive registration refuses tokens even though its identity is complete.

        The published endpoint owns this reply: it reports the inactive registration with
        its own status and body instead of a generic denial.
        """
        self.configuration.is_active = False
        self.configuration.save()

        response = self.xblock.lti_1p3_access_token(make_jwt_request(create_jwt(self.key, {})))

        self.assertEqual(response.status_code, 403)
        self.assertJSONEqual(response.content, {'error': 'inactive_configuration'})


@patch('lti_consumer.utils.log')
@patch('lti_consumer.utils.import_module')
class TestDynamicCustomParametersResolver(TestLtiConsumerXBlock):
    """
    Unit tests for lti_xblock utils resolve_custom_parameter_template method.
    """

    def setUp(self):
        super().setUp()

        self.logger = logging.getLogger()
        dj_settings.LTI_CUSTOM_PARAM_TEMPLATES = {
            'templated_param_value': 'customer_package.module:func',
        }
        self.mock_processor_module = Mock(func=Mock())

    def test_successful_resolve_custom_parameter_template(self, mock_import_module, *_):
        """
        Test a successful module import and execution. The template value to be resolved
        should be replaced by the processor.
        """

        custom_parameter_template_value = '${templated_param_value}'
        expected_resolved_value = 'resolved_value'
        mock_import_module.return_value = self.mock_processor_module
        self.mock_processor_module.func.return_value = expected_resolved_value

        resolved_value = resolve_custom_parameter_template(self.xblock, custom_parameter_template_value)

        mock_import_module.assert_called_once()
        self.assertEqual(resolved_value, expected_resolved_value)

    def test_resolve_custom_parameter_template_with_invalid_data_type_returned(self, mock_import_module, mock_log):
        """
        Test a successful module import and execution. The value returned by the processor should be a string object.
        Otherwise, it should log an error.
        """

        custom_parameter_template_value = '${templated_param_value}'
        mock_import_module.return_value = self.mock_processor_module
        self.mock_processor_module.func.return_value = 1

        resolved_value = resolve_custom_parameter_template(self.xblock, custom_parameter_template_value)

        self.assertEqual(resolved_value, custom_parameter_template_value)
        assert mock_log.error.called

    def test_resolve_custom_parameter_template_with_invalid_module(self, mock_import_module, mock_log):
        """
        Test a failed import with an undefined module. This should log an error.
        """
        mock_import_module.side_effect = ModuleNotFoundError
        custom_parameter_template_value = '${not_defined_parameter_template}'

        resolved_value = resolve_custom_parameter_template(self.xblock, custom_parameter_template_value)

        self.assertEqual(resolved_value, custom_parameter_template_value)
        assert mock_log.error.called

    def test_lti_custom_param_templates_not_configured(self, mock_import_module, mock_log):
        """
        Test the feature with LTI_CUSTOM_PARAM_TEMPLATES setting attribute not configured.
        """
        custom_parameter_template_value = '${templated_param_value}'

        del dj_settings.LTI_CUSTOM_PARAM_TEMPLATES

        resolved_value = resolve_custom_parameter_template(self.xblock, custom_parameter_template_value)

        self.assertEqual(resolved_value, custom_parameter_template_value)
        assert mock_log.error.called
        mock_import_module.asser_not_called()


class TestLti1p3AccessTokenJWK(TestBaseWithPatch):
    """
    Unit tests for LtiConsumerXBlock Access Token endpoint when using a
    LTI 1.3 setup with JWK authentication.
    """
    def setUp(self):
        super().setUp()
        self.xblock = make_xblock('lti_consumer', LtiConsumerXBlock, {
            'lti_version': 'lti_1p3',
            'lti_1p3_launch_url': 'http://tool.example/launch',
            'lti_1p3_oidc_url': 'http://tool.example/oidc',
            'lti_1p3_tool_keyset_url': "http://tool.example/keyset",
        })

        rsa_key = RSA.generate(2048).export_key('PEM')
        self.algo_obj = jwt.get_algorithm_by_name('RS256')
        private_key = self.algo_obj.prepare_key(rsa_key)
        private_jwk = json.loads(self.algo_obj.to_jwk(private_key))
        private_jwk['kid'] = '1'
        self.key = PyJWK.from_dict(private_jwk)

        jwt_token = create_jwt(self.key, {})
        self.request = make_jwt_request(jwt_token)

        # The token endpoint resolves the placement's published branch, so the published
        # block is the one this test built; building the consumer also loads the block.
        for target in (
            'lti_consumer.plugin.compat.load_published_xblock',
            'lti_consumer.plugin.compat.load_enough_xblock',
        ):
            patcher = patch(target)
            self.addCleanup(patcher.stop)
            patcher.start().return_value = self.xblock

        # Runtime identity is an explicit, selected registration plus its service row.
        self.placement, self.configuration = make_bound_placement(
            self.xblock,
            lti_1p3_tool_keyset_url="http://tool.example/keyset",
        )

    def make_keyset(self, keys):
        """
        Builds a keyset object with the given keys.
        """
        keys_dict = {'keys': []}
        for key in keys:
            keys_dict['keys'].append(key._jwk_data)  # pylint: disable=protected-access
        return PyJWKSet.from_dict(keys_dict)

    @patch("lti_consumer.lti_1p3.key_handlers.jwt.PyJWKClient.get_jwk_set")
    def test_access_token_using_keyset_url(self, get_jwk_set):
        """
        Test request using the provider's keyset URL instead of a public key.
        """
        # import pdb; pdb.set_trace()
        get_jwk_set.return_value = self.make_keyset([self.key])
        response = self.xblock.lti_1p3_access_token(self.request)
        get_jwk_set.assert_called_once()
        self.assertEqual(response.status_code, 200)

    @patch("lti_consumer.lti_1p3.key_handlers.jwt.PyJWKClient.get_jwk_set")
    def test_access_token_using_keyset_url_with_empty_keys(self, get_jwk_set):
        """
        Test request where the provider's keyset URL returns an empty list of keys.
        """
        # get_jwk_set.return_value = self.make_keyset([])
        get_jwk_set.side_effect = jwt.exceptions.PyJWKSetError
        response = self.xblock.lti_1p3_access_token(self.request)
        self.assertEqual(response.status_code, 400)
        self.assertJSONEqual(response.content, {"error": "invalid_client"})

    @patch("lti_consumer.lti_1p3.key_handlers.jwt.PyJWKClient.get_jwk_set")
    def test_access_token_using_keyset_url_with_wrong_keys(self, get_jwk_set):
        """
        Test request where the provider's keyset URL returns wrong keys.
        """
        rsa_key = RSA.generate(2048).export_key('PEM')
        private_key = self.algo_obj.prepare_key(rsa_key)
        private_jwk = json.loads(self.algo_obj.to_jwk(private_key))
        private_jwk['kid'] = 2
        key = PyJWK.from_dict(private_jwk)
        get_jwk_set.return_value = self.make_keyset([key])
        response = self.xblock.lti_1p3_access_token(self.request)
        self.assertEqual(response.status_code, 400)
        self.assertJSONEqual(response.content, {"error": "invalid_client"})

    @patch("requests.get")
    def test_access_token_using_keyset_url_that_fails(self, request):
        """
        Test request where the provider's keyset URL request fails.
        """
        request.side_effect = Exception("request fails")
        response = self.xblock.lti_1p3_access_token(self.request)
        self.assertEqual(response.status_code, 400)
        self.assertJSONEqual(response.content, {'error': 'invalid_client'})

    @patch("requests.get")
    def test_access_token_using_keyset_url_with_invalid_contents(self, request):
        """
        Test request where the provider's keyset URL doesn't return valid JSON.
        """
        response_mock = Mock()
        response_mock.status_code = 200
        response_mock.text = b'this is not a valid json'
        request.return_value = response_mock
        response = self.xblock.lti_1p3_access_token(self.request)
        self.assertEqual(response.status_code, 400)
        self.assertJSONEqual(response.content, {'error': 'invalid_client'})


class TestGetPiiSharingEnabled(TestLtiConsumerXBlock):
    """
    Unit tests for LtiConsumerXBlock.get_pii_sharing_enabled.
    """
    def test_no_service(self):
        self.assertTrue(self.xblock.get_pii_sharing_enabled())

    def test_a_placement_with_no_usable_registration_shares_nothing(self):
        """
        A placement that resolves no registration never unlocks the course PII gate.

        The block's own legacy PII fields cannot stand in for a missing registration.
        """
        lti_configuration = Mock()
        lti_configuration.configuration = Mock()
        lti_access_to_learners_editable_mock = Mock()
        lti_configuration.configuration.lti_access_to_learners_editable = lti_access_to_learners_editable_mock
        self.xblock.runtime.service.return_value = lti_configuration
        self.xblock.ask_to_send_username = True
        self.xblock.ask_to_send_full_name = True
        self.xblock.ask_to_send_email = True

        self.xblock.get_pii_sharing_enabled()

        lti_access_to_learners_editable_mock.assert_called_once_with(
            self.xblock.scope_ids.usage_id.context_key,
            False,
        )

    def test_a_reusable_placement_reads_the_course_flag_without_the_service(self):
        """
        The registration's selections are not the course gate and the gate never writes.

        The historical service method grandfathers a placement that already shares PII by
        enabling the course flag, so a registration-owned selection must never reach it.
        """
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, pii_share_email=True)
        service = get_mock_lti_configuration(editable=True)
        self.xblock.runtime.service.return_value = service

        with patch('lti_consumer.api.get_lti_pii_sharing_state_for_course', return_value=False) as gate:
            self.assertFalse(self.xblock.get_pii_sharing_enabled())

        gate.assert_called_once_with(self.xblock.scope_ids.usage_id.context_key)
        service.configuration.lti_access_to_learners_editable.assert_not_called()

    def test_a_reusable_placement_honours_the_course_flag_without_a_service(self):
        """A runtime without the configuration service still honours the course flag."""
        self.bind_placement(version=ReusableLtiConfiguration.LTI_1P1, pii_share_email=True)
        self.xblock.runtime.service.return_value = None

        with patch('lti_consumer.api.get_lti_pii_sharing_state_for_course', return_value=True):
            self.assertTrue(self.xblock.get_pii_sharing_enabled())

        with patch('lti_consumer.api.get_lti_pii_sharing_state_for_course', return_value=False):
            self.assertFalse(self.xblock.get_pii_sharing_enabled())

    def test_an_external_placement_keeps_the_service_gate(self):
        """External mode keeps the block's fields and the historical service gate."""
        self.xblock.config_type = 'external'
        self.xblock.external_config = 'test:external'
        self.xblock.ask_to_send_email = True
        service = get_mock_lti_configuration(editable=False)
        self.xblock.runtime.service.return_value = service

        self.assertFalse(self.xblock.get_pii_sharing_enabled())

        service.configuration.lti_access_to_learners_editable.assert_called_once_with(
            self.xblock.scope_ids.usage_id.context_key,
            True,
        )

    def test_the_launch_data_withholds_registration_pii_until_the_course_allows_it(self):
        """The outgoing 1.3 user data needs both the course flag and the selection."""
        self.bind_placement(
            version=ReusableLtiConfiguration.LTI_1P3,
            pii_share_username=True,
            pii_share_full_name=True,
            pii_share_email=True,
        )
        fake_user = Mock()
        fake_user.emails = ['abc@example.com']
        fake_user.full_name = 'fáke fǔll ñamë'
        fake_user.opt_attrs = {
            'edx-platform.user_id': 1,
            'edx-platform.user_role': 'student',
            'edx-platform.is_authenticated': True,
            'edx-platform.username': 'fake',
        }
        self.xblock.runtime.service(self, 'user').get_current_user = Mock(return_value=fake_user)
        self.xblock.get_context_title = Mock(return_value='context_title')

        with patch('lti_consumer.api.get_lti_pii_sharing_state_for_course', return_value=False):
            denied = self.xblock.get_lti_1p3_launch_data()

        self.assertIsNone(denied.email)
        self.assertIsNone(denied.preferred_username)
        self.assertIsNone(denied.name)

        with patch('lti_consumer.api.get_lti_pii_sharing_state_for_course', return_value=True):
            allowed = self.xblock.get_lti_1p3_launch_data()

        self.assertEqual(allowed.email, 'abc@example.com')
        self.assertEqual(allowed.preferred_username, 'fake')
        self.assertEqual(allowed.name, 'fáke fǔll ñamë')

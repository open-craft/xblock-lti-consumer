"""
Tests for LTI API.
"""
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlparse

import ddt
from Cryptodome.PublicKey import RSA
from django.db import connection
from django.test.testcases import TestCase
from django.test.utils import CaptureQueriesContext
from edx_django_utils.cache import get_cache_key
from opaque_keys.edx.keys import UsageKey

from lti_consumer.api import (
    config_id_for_block,
    get_deep_linking_data,
    get_end_assessment_return,
    get_lti_1p3_content_url,
    get_lti_1p3_launch_info,
    get_lti_1p3_launch_start_url,
    get_lti_consumer,
    get_lti_consumer_for_block,
    get_placement_configuration,
    get_placement_configuration_by_config_id,
    get_placement_configuration_by_usage_id,
    resolve_published_placement,
    validate_lti_1p3_launch_data,
)
from lti_consumer.data import Lti1p3LaunchData, Lti1p3ProctoringLaunchData
from lti_consumer.exceptions import (
    MissingPublishedBlock,
    MissingServiceRow,
    ResolutionReason,
    UnboundSelection,
    UnresolvedRegistration,
    UnsupportedVersion,
)
from lti_consumer.lti_xblock import LtiConsumerXBlock
from lti_consumer.models import Lti1p3Passport, LtiConfiguration, LtiDlContentItem, ReusableLtiConfiguration
from lti_consumer.resolver import ResolvedPlacement, resolve
from lti_consumer.tests.test_utils import TestBaseWithPatch, make_reusable_configuration, make_xblock
from lti_consumer.utils import get_data_from_cache

# it's convenient to have this in lowercase to compare to URLs
_test_config_id = "6c440bf4-face-beef-face-e8bcfb1e53bd"


class Lti1P3TestCase(TestBaseWithPatch):
    """
    Reusable test case for testing LTI 1.3 configurations.
    """
    def setUp(self):
        """
        Set up an empty block configuration.
        """
        self._setup_lti_block()

        super().setUp()

    def _setup_lti_block(self):
        """
        Set's up an LTI block that is used in some tests.
        """
        # Generate RSA and save exports
        rsa_key = RSA.generate(1024)
        public_key = rsa_key.publickey().export_key()

        xblock_attributes = {
            'lti_version': LtiConfiguration.LTI_1P3,
            'lti_1p3_launch_url': 'http://tool.example/launch',
            'lti_1p3_oidc_url': 'http://tool.example/oidc',
            # We need to set the values below because they are not automatically
            # generated until the user selects `lti_version == 'lti_1p3'` on the
            # Studio configuration view.
            'lti_1p3_tool_public_key': public_key,
        }
        self.xblock = make_xblock('lti_consumer', LtiConsumerXBlock, xblock_attributes)
        self.location = self.xblock.scope_ids.usage_id
        self.other_location = UsageKey.from_string("block-v1:course+101+2024+type@lti_consumer+block@test")

    def make_selected_registration(self, **kwargs):
        """Create one saved registration and make this test block select it."""
        # Declarative AGS would create a line item while the consumer is built; tests that
        # assert a select-only read keep that legitimate service write out of the way.
        values = {
            'lti_1p3_launch_url': 'http://tool.example/launch',
            'lti_1p3_oidc_url': 'http://tool.example/oidc',
            'lti_advantage_ags_mode': 'disabled',
        }
        values.update(kwargs)
        configuration = make_reusable_configuration(**values)
        self.xblock.reusable_configuration_id = str(configuration.passport_id)
        return configuration

    def make_placement_row(self, **kwargs):
        """Create the placement service row this test block is addressed by."""
        values = {'location': self.location, 'version': LtiConfiguration.LTI_1P3}
        values.update(kwargs)
        return LtiConfiguration.objects.create(**values)

    def resolved_external(self):
        """Return the resolution the external mode reports: no selection, no registration."""
        return ResolvedPlacement(configuration=None, version=None, external=True, settings={})


class TestPlacementConfigurationReads(Lti1P3TestCase):
    """
    J10: a runtime read returns the existing service row, never provisioning one.

    The row, its derived foreign key and its registration are the publishing path's
    output. A launch, callback, preview or presentation read only consumes them, and a
    placement without a row fails with its own typed error instead of being reported as
    an unresolved selection.
    """

    def test_a_missing_row_is_its_own_typed_error_and_is_not_created(self):
        """A placement with no service row reports a provisioning failure, not a reselect."""
        with self.assertRaises(MissingServiceRow) as raised:
            config_id_for_block(self.xblock)

        self.assertIs(raised.exception.reason, ResolutionReason.MISSING_SERVICE_ROW)
        self.assertEqual(raised.exception.usage_key, self.location)
        self.assertFalse(LtiConfiguration.objects.exists())

    def test_the_row_is_read_with_selects_only(self):
        """Reading a placement's config ID issues no write and changes no row."""
        placement = self.make_placement_row()
        rows_before = LtiConfiguration.objects.count()

        with CaptureQueriesContext(connection) as captured:
            config_id = config_id_for_block(self.xblock)

        self.assertEqual(config_id, placement.config_id)
        self.assertTrue(captured.captured_queries)
        for query in captured.captured_queries:
            self.assertTrue(query['sql'].lstrip().upper().startswith('SELECT'), query['sql'])
        self.assertEqual(LtiConfiguration.objects.count(), rows_before)
        placement.refresh_from_db()
        self.assertIsNone(placement.reusable_configuration)

    def test_a_placement_is_addressed_by_config_id_without_creating_one(self):
        """A callback-addressed read returns an existing row and reports a missing one."""
        placement = self.make_placement_row()

        self.assertEqual(get_placement_configuration_by_config_id(placement.config_id), placement)
        self.assertEqual(get_placement_configuration_by_config_id(str(placement.config_id)), placement)

        with self.assertRaises(MissingServiceRow):
            get_placement_configuration_by_config_id(_test_config_id)
        with self.assertRaises(MissingServiceRow):
            get_placement_configuration_by_config_id('not-a-uuid')
        self.assertEqual(LtiConfiguration.objects.count(), 1)

    def test_a_placement_is_addressed_by_usage_id_without_creating_one(self):
        """A usage-addressed read returns an existing row and reports an unusable key."""
        placement = self.make_placement_row()

        self.assertEqual(get_placement_configuration_by_usage_id(str(self.location)), placement)
        self.assertEqual(get_placement_configuration_by_usage_id(self.location), placement)

        with self.assertRaises(MissingServiceRow):
            get_placement_configuration_by_usage_id(str(self.other_location))
        with self.assertRaises(MissingServiceRow):
            get_placement_configuration_by_usage_id('not-a-usage-key')
        self.assertEqual(LtiConfiguration.objects.count(), 1)

    def test_a_placement_is_read_from_the_block_without_provisioning(self):
        """The block-addressed read is a lookup only."""
        with self.assertRaises(MissingServiceRow):
            get_placement_configuration(self.xblock)
        self.assertFalse(LtiConfiguration.objects.exists())

        placement = self.make_placement_row()
        self.assertEqual(get_placement_configuration(self.xblock), placement)

    def test_the_published_branch_is_the_only_one_a_callback_resolves(self):
        """A callback-addressed read resolves the published block's selection."""
        selected = self.make_selected_registration()
        rival = make_reusable_configuration(name='Row binding that is not the selection')
        placement = self.make_placement_row(reusable_configuration=rival)

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=self.xblock) as load:
            row, resolved = resolve_published_placement(placement.config_id)

        self.assertEqual(row, placement)
        self.assertEqual(resolved.configuration, selected)
        load.assert_called_once_with(self.location)

    def test_a_standalone_row_has_no_published_branch(self):
        """A location-less service row fails typed before any modulestore work."""
        placement = LtiConfiguration.objects.create(
            version=LtiConfiguration.LTI_1P1,
            config_store=LtiConfiguration.CONFIG_ON_DB,
            config_id=_test_config_id,
        )
        self.assertIsNone(placement.location)

        with patch('lti_consumer.plugin.compat.load_published_xblock') as load_published:
            with self.assertRaises(MissingPublishedBlock) as raised:
                resolve_published_placement(placement.config_id)

        self.assertIs(raised.exception.reason, ResolutionReason.MISSING_PUBLISHED_BLOCK)
        load_published.assert_not_called()
        self.assertFalse(ReusableLtiConfiguration.objects.exists())

    def test_a_missing_published_block_is_typed_and_does_not_fall_back(self):
        """A deleted or unpublished block leaves the callback with no placement."""
        self.make_selected_registration()
        placement = self.make_placement_row()

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=None):
            with self.assertRaises(MissingPublishedBlock):
                resolve_published_placement(placement.config_id)

    def test_an_external_placement_is_read_as_its_own_mode_without_a_registration(self):
        """An external placement keeps its own mode and reads no registration."""
        self.xblock.config_type = 'external'
        self.xblock.external_config = 'test-app:test-slug'
        placement = self.make_placement_row(
            config_store=LtiConfiguration.CONFIG_EXTERNAL,
            external_id='test-app:test-slug',
        )

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=self.xblock):
            row, resolved = resolve_published_placement(placement.config_id)

        self.assertEqual(row, placement)
        self.assertTrue(resolved.external)
        self.assertIsNone(resolved.configuration)
        self.assertFalse(ReusableLtiConfiguration.objects.exists())

    def test_a_read_never_repairs_the_derived_binding_or_the_retained_table(self):
        """A stale row binding is not repaired, and the retained passport table stays untouched."""
        selected = self.make_selected_registration()
        placement = self.make_placement_row()
        self.assertIsNone(placement.reusable_configuration)

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=self.xblock):
            row, resolved = resolve_published_placement(placement.config_id)

        self.assertEqual(resolved.configuration, selected)
        row.refresh_from_db()
        self.assertIsNone(row.reusable_configuration)
        self.assertFalse(Lti1p3Passport.objects.exists())


class TestConsumerForBlock(Lti1P3TestCase):
    """
    The caller's branch decides which registration supplies identity and settings.

    The block's ``reusable_configuration_id`` and ``placement_overrides`` are the only
    selection and override source; the row's derived foreign key, the retained passport
    table and the block's legacy key material are not read.
    """

    def test_the_selected_registration_supplies_identity_and_launch_settings(self):
        """A launch builds its consumer from the registration the content selects."""
        configuration = self.make_selected_registration(
            lti_1p3_client_id='selected-client-id',
            lti_1p3_deployment_id='deployment-3',
            lti_1p3_launch_url='https://selected.example/launch',
        )
        self.make_placement_row()

        consumer = get_lti_consumer_for_block(self.xblock)

        self.assertEqual(consumer.client_id, 'selected-client-id')
        self.assertEqual(consumer.deployment_id, 'deployment-3')
        self.assertEqual(consumer.launch_url, 'https://selected.example/launch')
        self.assertEqual(consumer.client_id, configuration.lti_1p3_client_id)

    def test_a_competing_foreign_key_is_not_an_identity_source(self):
        """A row bound to another registration does not change what the launch serves."""
        selected = self.make_selected_registration(lti_1p3_client_id='selected-client-id')
        rival = make_reusable_configuration(lti_1p3_client_id='rival-client-id')
        self.make_placement_row(reusable_configuration=rival)

        consumer = get_lti_consumer_for_block(self.xblock)

        self.assertEqual(consumer.client_id, 'selected-client-id')
        self.assertNotEqual(consumer.client_id, rival.lti_1p3_client_id)
        self.assertEqual(selected.lti_1p3_client_id, consumer.client_id)

    def test_a_runtime_launch_performs_no_writes(self):
        """Building a launch consumer never creates or repairs a row, binding or index."""
        self.make_selected_registration()
        placement = self.make_placement_row()
        rows_before = LtiConfiguration.objects.count()
        configurations_before = ReusableLtiConfiguration.objects.count()

        with CaptureQueriesContext(connection) as captured:
            get_lti_consumer_for_block(self.xblock)

        for query in captured.captured_queries:
            self.assertTrue(query['sql'].lstrip().upper().startswith('SELECT'), query['sql'])
        self.assertEqual(LtiConfiguration.objects.count(), rows_before)
        self.assertEqual(ReusableLtiConfiguration.objects.count(), configurations_before)
        placement.refresh_from_db()
        self.assertIsNone(placement.reusable_configuration)

    def test_a_missing_service_row_denies_the_launch_before_reading_a_registration(self):
        """A provisioning failure is reported as itself, not as a reselect."""
        self.make_selected_registration()

        with self.assertRaises(MissingServiceRow):
            get_lti_consumer_for_block(self.xblock)
        self.assertFalse(LtiConfiguration.objects.exists())

    def test_an_unbound_block_is_a_selection_error(self):
        """No selection is unbound; the retained passport table and block fields are no substitute."""
        self.make_placement_row()
        self.xblock.lti_1p3_passport_id = str(make_reusable_configuration().passport_id)

        with self.assertRaises(UnboundSelection):
            get_lti_consumer_for_block(self.xblock)

    def test_an_inactive_registration_is_a_registration_error(self):
        """An inactive registration is its own failure, not a missing selection."""
        self.make_selected_registration(is_active=False)
        self.make_placement_row()

        with self.assertRaises(UnresolvedRegistration) as raised:
            get_lti_consumer_for_block(self.xblock)

        self.assertIs(raised.exception.reason, ResolutionReason.INACTIVE)

    def test_an_incomplete_registration_is_a_registration_error(self):
        """A registration missing its tool key source cannot serve a launch."""
        self.make_selected_registration(lti_1p3_tool_public_key='', lti_1p3_tool_keyset_url='')
        self.make_placement_row()

        with self.assertRaises(UnresolvedRegistration) as raised:
            get_lti_consumer_for_block(self.xblock)

        self.assertIs(raised.exception.reason, ResolutionReason.INCOMPLETE)

    def test_an_unusable_version_is_its_own_failure(self):
        """A registration with no usable version is neither unbound nor incomplete."""
        self.make_selected_registration(version=None, generate_keys=False)
        self.make_placement_row()

        with self.assertRaises(UnsupportedVersion):
            get_lti_consumer_for_block(self.xblock)

    def test_an_ineligible_registration_is_not_reported_as_unbound(self):
        """A registration whose Creation Context does not cover the course is ineligible."""
        self.make_selected_registration(context_type='course', context_key='course-v1:Other+Course+Run')
        self.make_placement_row()

        with self.assertRaises(UnresolvedRegistration) as raised:
            get_lti_consumer_for_block(self.xblock)

        self.assertIs(raised.exception.reason, ResolutionReason.INELIGIBLE)

    def test_a_reusable_1p1_launch_reads_registration_credentials(self):
        """1.1 tool key, secret and launch URL come from the registration, not the block or row."""
        configuration = make_reusable_configuration(
            version=ReusableLtiConfiguration.LTI_1P1,
            generate_keys=False,
            lti_1p1_launch_url='https://tool.example/1p1-launch',
            lti_1p1_client_key='registration-key',
            lti_1p1_client_secret='registration-secret',
        )
        self.xblock.reusable_configuration_id = str(configuration.passport_id)
        self.xblock.launch_url = 'https://block.example/launch'
        placement = self.make_placement_row(version=ReusableLtiConfiguration.LTI_1P1)
        placement.lti_1p1_client_key = 'row-key'
        placement.lti_1p1_client_secret = 'row-secret'
        placement.lti_1p1_launch_url = 'https://row.example/launch'
        placement.save()

        consumer = get_lti_consumer_for_block(self.xblock)

        self.assertEqual(consumer.lti_launch_url, 'https://tool.example/1p1-launch')
        self.assertEqual(consumer.oauth_key, 'registration-key')
        self.assertEqual(consumer.oauth_secret, 'registration-secret')

    def test_a_falsy_override_is_an_override_not_inheritance(self):
        """J12: a present empty launch URL masks the registration default instead of inheriting it."""
        configuration = make_reusable_configuration(
            version=ReusableLtiConfiguration.LTI_1P1,
            generate_keys=False,
            lti_1p1_launch_url='https://tool.example/1p1-launch',
            lti_1p1_client_key='registration-key',
            lti_1p1_client_secret='registration-secret',
        )
        self.xblock.reusable_configuration_id = str(configuration.passport_id)
        self.xblock.placement_overrides = {'launch_url': ''}
        self.make_placement_row(version=ReusableLtiConfiguration.LTI_1P1)

        with self.assertRaises(UnresolvedRegistration) as raised:
            get_lti_consumer_for_block(self.xblock)

        self.assertIs(raised.exception.reason, ResolutionReason.INCOMPLETE)

    def test_a_falsy_override_keeps_its_value(self):
        """J12: an explicit zero is the effective value, distinct from an absent key."""
        self.make_selected_registration()
        self.xblock.placement_overrides = {'weight': 0}

        self.assertEqual(resolve(self.xblock).settings['weight'], 0)
        self.assertIsNone(resolve(self.xblock).settings.get('weight_absent'))

    def test_an_external_placement_keeps_its_own_identity(self):
        """External mode builds from the provider and reads no registration."""
        self.xblock.config_type = 'external'
        self.xblock.external_config = 'test-app:test-slug'
        self.make_placement_row(
            config_store=LtiConfiguration.CONFIG_EXTERNAL,
            external_id='test-app:test-slug',
        )
        private_key = RSA.generate(1024)
        external_config = {
            'version': LtiConfiguration.LTI_1P3,
            'lti_1p3_client_id': 'external-client-id',
            'lti_1p3_deployment_id': 'external-deployment',
            'lti_1p3_launch_url': 'https://external.example/launch',
            'lti_1p3_private_key': private_key.export_key('PEM').decode(),
            'lti_1p3_private_key_id': 'external-key-id',
            'lti_1p3_tool_public_key': self.xblock.lti_1p3_tool_public_key,
        }

        with patch('lti_consumer.models.get_external_config_from_filter', return_value=external_config), \
                patch('lti_consumer.models.external_multiple_launch_urls_enabled', return_value=False):
            consumer = get_lti_consumer_for_block(self.xblock)

        self.assertEqual(consumer.client_id, 'external-client-id')
        self.assertEqual(consumer.deployment_id, 'external-deployment')
        self.assertFalse(ReusableLtiConfiguration.objects.exists())


class TestGetLtiConsumerByConfigId(Lti1P3TestCase):
    """A placement-addressed callback builds the consumer for the published branch only."""

    def test_the_published_selection_supplies_the_consumer(self):
        """The callback's consumer comes from the published content, not the row binding."""
        selected = self.make_selected_registration(lti_1p3_client_id='selected-client-id')
        rival = make_reusable_configuration(lti_1p3_client_id='rival-client-id')
        placement = self.make_placement_row(reusable_configuration=rival)

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=self.xblock):
            consumer = get_lti_consumer(placement.config_id)

        self.assertEqual(consumer.client_id, selected.lti_1p3_client_id)
        self.assertNotEqual(consumer.client_id, rival.lti_1p3_client_id)

    def test_a_missing_row_is_a_provisioning_error(self):
        """An unknown placement has no consumer and no row is created."""
        with self.assertRaises(MissingServiceRow):
            get_lti_consumer(_test_config_id)
        self.assertFalse(LtiConfiguration.objects.exists())

    def test_a_missing_published_block_denies_the_callback(self):
        """A placement with no published version fails closed."""
        self.make_selected_registration()
        placement = self.make_placement_row()

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=None):
            with self.assertRaises(MissingPublishedBlock):
                get_lti_consumer(placement.config_id)

    def test_a_callback_consumer_for_an_external_placement_uses_the_provider(self):
        """External mode is preserved on the callback path and reads no registration."""
        self.xblock.config_type = 'external'
        self.xblock.external_config = 'test-app:test-slug'
        placement = self.make_placement_row(
            config_store=LtiConfiguration.CONFIG_EXTERNAL,
            external_id='test-app:test-slug',
        )
        private_key = RSA.generate(1024)
        external_config = {
            'version': LtiConfiguration.LTI_1P3,
            'lti_1p3_client_id': 'external-client-id',
            'lti_1p3_launch_url': 'https://external.example/launch',
            'lti_1p3_private_key': private_key.export_key('PEM').decode(),
            'lti_1p3_private_key_id': 'external-key-id',
            'lti_1p3_tool_public_key': self.xblock.lti_1p3_tool_public_key,
        }

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=self.xblock), \
                patch('lti_consumer.models.get_external_config_from_filter', return_value=external_config), \
                patch('lti_consumer.models.external_multiple_launch_urls_enabled', return_value=False):
            consumer = get_lti_consumer(placement.config_id)

        self.assertEqual(consumer.client_id, 'external-client-id')
        self.assertFalse(ReusableLtiConfiguration.objects.exists())

    def test_a_callback_read_performs_no_writes(self):
        """The callback read issues selects only and leaves the derived binding unset."""
        self.make_selected_registration()
        placement = self.make_placement_row()
        rows_before = LtiConfiguration.objects.count()

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=self.xblock), \
                CaptureQueriesContext(connection) as captured:
            get_lti_consumer(placement.config_id)

        for query in captured.captured_queries:
            self.assertTrue(query['sql'].lstrip().upper().startswith('SELECT'), query['sql'])
        self.assertEqual(LtiConfiguration.objects.count(), rows_before)
        placement.refresh_from_db()
        self.assertIsNone(placement.reusable_configuration)


@ddt.ddt
class TestValidateLti1p3LaunchData(TestCase):
    """
    Unit tests for validate_lti_1p3_launch_data API method.
    """
    def setUp(self):
        # Patch internal method to avoid calls to modulestore
        super().setUp()
        patcher = patch(
            'lti_consumer.models.LtiConfiguration.get_lti_consumer',
        )
        self.addCleanup(patcher.stop)

    def _assert_required_context_id_message(self, validation_messages):
        """
        Assert that validation_messages is the correct list of validation_messages for the required context_id
        attribute.

        Arguments:
            validation_messages (list): a list of strings representing validation messages
        """
        self.assertEqual(
            validation_messages,
            ["The context_id attribute is required in the launch data if any optional context properties are provided."]
        )

    def test_valid(self):
        """
        Ensure that valid instances of Lti1p3LaunchData are appropriately validated.
        """
        launch_data = Lti1p3LaunchData(
            user_id="1",
            user_role="student",
            config_id=_test_config_id,
            resource_link_id="resource_link_id",
            context_id="1",
            context_type=["course_offering"],
        )

        is_valid, validation_messages = validate_lti_1p3_launch_data(launch_data)

        self.assertEqual(is_valid, True)
        self.assertEqual(validation_messages, [])

    def test_invalid_context_values_context_id_required(self):
        """
        Ensure that instances of Lti1p3LaunchData that are instantiated with optional context_* attributes also are
        instantiated with the context_id attribute.
        """
        launch_data = Lti1p3LaunchData(
            user_id="1",
            user_role="student",
            config_id=_test_config_id,
            resource_link_id="resource_link_id",
        )

        launch_data.context_type = ["course_offering"]
        is_valid, validation_messages = validate_lti_1p3_launch_data(launch_data)
        self.assertEqual(is_valid, False)
        self._assert_required_context_id_message(validation_messages)

        launch_data.context_title = "context_title"
        is_valid, validation_messages = validate_lti_1p3_launch_data(launch_data)
        self.assertEqual(is_valid, False)
        self._assert_required_context_id_message(validation_messages)

        launch_data.context_label = "context_label"
        is_valid, validation_messages = validate_lti_1p3_launch_data(launch_data)
        self.assertEqual(is_valid, False)
        self._assert_required_context_id_message(validation_messages)

    @ddt.data("cat", "")
    def test_invalid_user_role(self, user_role):
        """
        Ensure that instances of Lti1p3LaunchData are instantiated with a user_role that is in the LTI_1P3_ROLE_MAP.
        """
        launch_data = Lti1p3LaunchData(
            user_id="1",
            user_role=user_role,
            config_id=_test_config_id,
            resource_link_id="resource_link_id",
        )

        is_valid, validation_messages = validate_lti_1p3_launch_data(launch_data)

        self.assertEqual(is_valid, False)
        self.assertEqual(
            validation_messages,
            [f"The user_role attribute {user_role} is not a valid user_role."]
        )

    def test_none_user_role(self):
        """
        Ensure that instances of Lti1p3LaunchData can be instantiated with a value of None for user_role.
        """
        launch_data = Lti1p3LaunchData(
            user_id="1",
            user_role=None,
            config_id=_test_config_id,
            resource_link_id="resource_link_id",
        )

        is_valid, validation_messages = validate_lti_1p3_launch_data(launch_data)

        self.assertEqual(is_valid, True)
        self.assertEqual(validation_messages, [])

    def test_invalid_context_type(self):
        """
        Ensure that instances of Lti1p3LaunchData are instantiated with a context_type that is one of group,
        course_offering, course_section, or course_template.
        """
        context_type = "invalid_context"

        launch_data = Lti1p3LaunchData(
            user_id="1",
            user_role="student",
            config_id=_test_config_id,
            resource_link_id="resource_link_id",
            context_id="1",
            context_type=context_type,
        )

        is_valid, validation_messages = validate_lti_1p3_launch_data(launch_data)

        self.assertEqual(is_valid, False)
        self.assertEqual(
            validation_messages,
            [f"The context_type attribute {context_type} in the launch data is not a valid context_type."]
        )

    @ddt.data("LtiStartProctoring", "LtiEndAssessment")
    def test_required_proctoring_launch_data_for_proctoring_message_type(self, message_type):
        launch_data = Lti1p3LaunchData(
            user_id="1",
            user_role="student",
            config_id=_test_config_id,
            resource_link_id="resource_link_id",
            message_type=message_type
        )

        is_valid, validation_messages = validate_lti_1p3_launch_data(launch_data)

        self.assertEqual(is_valid, False)
        self.assertEqual(
            validation_messages,
            [
                "The proctoring_launch_data attribute is required if the message_type attribute is "
                "\"LtiStartProctoring\" or \"LtiEndAssessment\"."
            ]
        )

    @ddt.data(None, "")
    def test_required_start_assessment_url_for_start_proctoring_message_type(self, start_assessment_url):
        proctoring_launch_data = Lti1p3ProctoringLaunchData(attempt_number=1, start_assessment_url=start_assessment_url)

        launch_data = Lti1p3LaunchData(
            user_id="1",
            user_role="student",
            config_id=_test_config_id,
            resource_link_id="resource_link_id",
            message_type="LtiStartProctoring",
            proctoring_launch_data=proctoring_launch_data,
        )

        is_valid, validation_messages = validate_lti_1p3_launch_data(launch_data)

        self.assertEqual(is_valid, False)
        self.assertEqual(
            validation_messages,
            [
                "The proctoring_start_assessment_url attribute is required if the message_type attribute is"
                " \"LtiStartProctoring\"."
            ]
        )


class TestGetLti1p3LaunchInfo(Lti1P3TestCase):
    """
    Unit tests for get_lti1p3_launch_info API method.

    The setup URLs and identity come from the caller branch's resolved registration; the
    row's derived foreign key is not an identity source. The consumer build is stubbed so
    the test states the identity rule without creating Advantage service state.
    """
    def setUp(self):
        self.maxDiff = 30000
        patcher = patch(
            'lti_consumer.models.LtiConfiguration.get_lti_consumer',
        )
        self.addCleanup(patcher.stop)
        self._get_lti_consumer_patch = patcher.start()
        mock_consumer = Mock()
        mock_consumer.prepare_preflight_url.return_value = "http://example.com"
        mock_consumer.lti_dl_enabled.return_value = False
        self._get_lti_consumer_patch.return_value = mock_consumer

        return super().setUp()

    @staticmethod
    def _get_lti_1p3_launch_data(config_id=_test_config_id):
        return Lti1p3LaunchData(
            user_id="1",
            user_role="student",
            config_id=config_id,
            resource_link_id="resource_link_id",
        )

    def test_launch_info_uses_the_resolved_registration_identity(self):
        """Client ID, keyset and token URLs come from the resolved registration."""
        configuration = self.make_selected_registration(
            lti_1p3_client_id='reusable-client-id',
            lti_1p3_deployment_id='deployment-7',
        )
        placement = self.make_placement_row(config_id=_test_config_id)

        launch_info = get_lti_1p3_launch_info(
            self._get_lti_1p3_launch_data(),
            resolve(self.xblock),
        )

        self.assertEqual(launch_info['client_id'], 'reusable-client-id')
        self.assertEqual(launch_info['deployment_id'], 'deployment-7')
        self.assertIn(str(configuration.passport_id), launch_info['keyset_url'])
        self.assertIn(str(configuration.passport_id), launch_info['token_url'])
        self.assertIsNotNone(placement.config_id)

    def test_launch_info_for_a_placement_without_a_location(self):
        """An unplaced service row still reports the resolved registration's setup URLs."""
        configuration = self.make_selected_registration(
            lti_1p3_client_id='reusable-client-id',
        )
        LtiConfiguration.objects.create(
            version=LtiConfiguration.LTI_1P3,
            config_id=_test_config_id,
            reusable_configuration=configuration,
        )

        launch_info = get_lti_1p3_launch_info(
            self._get_lti_1p3_launch_data(),
            resolve(self.xblock),
        )

        self.assertEqual(launch_info['client_id'], 'reusable-client-id')
        self.assertIn(str(configuration.passport_id), launch_info['keyset_url'])

    def test_launch_info_defaults_the_deployment_id_to_one(self):
        """A registration with no stored deployment ID keeps the historical value."""
        self.make_selected_registration(lti_1p3_deployment_id='')
        self.make_placement_row(config_id=_test_config_id)

        launch_info = get_lti_1p3_launch_info(
            self._get_lti_1p3_launch_data(),
            resolve(self.xblock),
        )

        self.assertEqual(launch_info['deployment_id'], "1")

    def test_launch_info_never_reads_the_derived_foreign_key(self):
        """A row bound to another registration does not change the reported identity."""
        selected = self.make_selected_registration(lti_1p3_client_id='selected-client-id')
        rival = make_reusable_configuration(lti_1p3_client_id='rival-client-id')
        self.make_placement_row(config_id=_test_config_id, reusable_configuration=rival)

        launch_info = get_lti_1p3_launch_info(
            self._get_lti_1p3_launch_data(),
            resolve(self.xblock),
        )

        self.assertEqual(launch_info['client_id'], 'selected-client-id')
        self.assertNotEqual(launch_info['client_id'], rival.lti_1p3_client_id)
        self.assertIn(str(selected.passport_id), launch_info['keyset_url'])

    def test_launch_info_reports_deep_linking_content(self):
        """Deep Linking setup URLs and saved content come from the placement row."""
        self.make_selected_registration()
        lti_config = self.make_placement_row(config_id=_test_config_id)
        LtiDlContentItem.objects.create(
            lti_configuration=lti_config,
            content_type=LtiDlContentItem.IMAGE,
            attributes={"test": "this is a test attribute"},
        )
        self._get_lti_consumer_patch.return_value.lti_dl_enabled.return_value = True

        launch_info = get_lti_1p3_launch_info(
            self._get_lti_1p3_launch_data(),
            resolve(self.xblock),
        )

        self.assertEqual(launch_info['deep_linking_launch_url'], 'http://example.com')
        self.assertEqual(
            launch_info['deep_linking_content_items'],
            '[\n    {\n        "test": "this is a test attribute"\n    }\n]',
        )

    @patch('lti_consumer.api.get_external_config_from_filter')
    def test_launch_info_for_an_external_configuration(self, filter_mock):
        """An external placement keeps the provider's identity and setup URLs."""
        external_id = 'test-app:test-slug'
        external_config = {'lti_1p3_client_id': 'test-client-id', 'lti_1p3_deployment_id': '12'}
        filter_mock.return_value = external_config
        lti_config = self.make_placement_row(
            config_id=_test_config_id,
            config_store=LtiConfiguration.CONFIG_EXTERNAL,
            external_id=external_id,
        )

        launch_info = get_lti_1p3_launch_info(
            self._get_lti_1p3_launch_data(),
            self.resolved_external(),
        )

        self.assertEqual(
            launch_info,
            {
                'client_id': external_config.get('lti_1p3_client_id'),
                'keyset_url': 'https://example.com/api/lti_consumer/v1/public_keysets/{}'.format(
                    lti_config.external_id.replace(':', '/'),
                ),
                'deployment_id': external_config.get('lti_1p3_deployment_id', '1'),
                'oidc_callback': 'https://example.com/api/lti_consumer/v1/launch/',
                'token_url': 'https://example.com/api/lti_consumer/v1/token/{}'.format(
                    lti_config.external_id.replace(':', '/'),
                ),
                'deep_linking_launch_url': None,
                'deep_linking_content_items': None,
            },
        )
        filter_mock.assert_called_once_with({}, external_id)

    def test_launch_info_reports_a_missing_service_row(self):
        """A placement with no row reports the provisioning failure, not a reselect."""
        self.make_selected_registration()
        resolved = resolve(self.xblock)

        with self.assertRaises(MissingServiceRow):
            get_lti_1p3_launch_info(self._get_lti_1p3_launch_data(), resolved)
        self.assertFalse(LtiConfiguration.objects.exists())


class TestGetLti1p3LaunchUrl(Lti1P3TestCase):
    """
    Unit tests for get_lti_1p3_launch_start_url API method.
    """
    def setUp(self):
        """
        Method to set up test data.
        """
        super().setUp()
        self.configuration = self.make_selected_registration()
        self.lti_config = self.make_placement_row(config_id=_test_config_id)

    def _get_lti_1p3_launch_data(self):
        return Lti1p3LaunchData(
            user_id="1",
            user_role="student",
            config_id=self.lti_config.config_id,
            resource_link_id="resource_link_id",
        )

    def test_get_normal_lti_launch_url(self):
        """
        Check if the correct launch url is retrieved for a normal LTI 1.3 launch.
        """
        launch_data = self._get_lti_1p3_launch_data()

        launch_url = get_lti_1p3_launch_start_url(launch_data, resolved=resolve(self.xblock))

        parameters = parse_qs(urlparse(launch_url).query)
        launch_data = get_data_from_cache(parameters.get("lti_message_hint")[0])

        self.assertEqual(launch_data.message_type, "LtiResourceLinkRequest")
        self.assertEqual(launch_data.deep_linking_content_item_id, None)

    def test_get_deep_linking_lti_launch_url(self):
        """
        Check if the correct launch url is retrieved for a deep linking LTI 1.3 launch.
        """
        launch_data = self._get_lti_1p3_launch_data()

        launch_url = get_lti_1p3_launch_start_url(
            launch_data, deep_link_launch=True, resolved=resolve(self.xblock),
        )

        parameters = parse_qs(urlparse(launch_url).query)
        launch_data = get_data_from_cache(parameters.get("lti_message_hint")[0])

        self.assertEqual(launch_data.message_type, "LtiDeepLinkingRequest")
        self.assertEqual(launch_data.deep_linking_content_item_id, None)

    def test_a_callback_resolves_the_published_branch(self):
        """
        Without a caller-branch resolution the launch resolves the published placement.
        """
        launch_data = self._get_lti_1p3_launch_data()
        resolved = resolve(self.xblock)

        with patch(
            'lti_consumer.api.resolve_published_placement',
            return_value=(self.lti_config, resolved),
        ) as resolve_published:
            launch_url = get_lti_1p3_launch_start_url(launch_data)

        resolve_published.assert_called_once_with(launch_data.config_id)
        self.assertIn('lti_message_hint', parse_qs(urlparse(launch_url).query))

    @patch('lti_consumer.models.get_external_config_from_filter')
    @patch('lti_consumer.models.external_multiple_launch_urls_enabled', return_value=False)
    def test_an_external_launch_start_url_uses_the_provider_oidc_url(self, _multiple_urls, filter_mock):
        """The external mode keeps the provider's OIDC URL for the preflight."""
        private_key = RSA.generate(1024)
        filter_mock.return_value = {
            'version': LtiConfiguration.LTI_1P3,
            'lti_1p3_client_id': 'external-client-id',
            'lti_1p3_oidc_url': 'https://external.example/oidc',
            'lti_1p3_launch_url': 'https://external.example/launch',
            'lti_1p3_private_key': private_key.export_key('PEM').decode(),
            'lti_1p3_private_key_id': 'external-key-id',
            'lti_1p3_tool_public_key': self.xblock.lti_1p3_tool_public_key,
        }
        self.xblock.config_type = 'external'
        self.xblock.external_config = 'test-app:test-slug'
        LtiConfiguration.objects.filter(pk=self.lti_config.pk).update(
            config_store=LtiConfiguration.CONFIG_EXTERNAL,
            external_id='test-app:test-slug',
        )

        launch_url = get_lti_1p3_launch_start_url(
            self._get_lti_1p3_launch_data(),
            resolved=self.resolved_external(),
        )

        self.assertTrue(launch_url.startswith('https://external.example/oidc?'), launch_url)
        # The block's selected registration is not a source in external mode.
        self.assertNotIn('tool.example', launch_url)

    def test_unbound_placement_cannot_start_a_launch(self):
        """
        Check that a placement with no selection cannot start the OIDC preflight.
        """
        self.xblock.reusable_configuration_id = ''

        with self.assertRaises(UnboundSelection):
            get_lti_1p3_launch_start_url(self._get_lti_1p3_launch_data(), resolved=resolve(self.xblock))

    def test_inactive_configuration_cannot_start_a_launch(self):
        """
        Check that an inactive registration refuses the OIDC preflight.
        """
        self.configuration.is_active = False
        self.configuration.save()

        with self.assertRaises(UnresolvedRegistration) as raised:
            get_lti_1p3_launch_start_url(self._get_lti_1p3_launch_data(), resolved=resolve(self.xblock))

        self.assertIs(raised.exception.reason, ResolutionReason.INACTIVE)

    def test_unassigned_version_cannot_start_a_launch(self):
        """
        Check that a registration without a usable version refuses the OIDC preflight.
        """
        self.configuration.version = None
        self.configuration.save()

        with self.assertRaises(UnsupportedVersion):
            get_lti_1p3_launch_start_url(self._get_lti_1p3_launch_data(), resolved=resolve(self.xblock))

    def test_get_deep_linking_content_item_launch_url(self):
        """
        Check if the correct launch url is retrieved for a deep linking content item launch.
        """
        launch_data = self._get_lti_1p3_launch_data()
        resolved = resolve(self.xblock)

        launch_url = get_lti_1p3_launch_start_url(launch_data, resolved=resolved)
        self.assertIn('lti_message_hint', parse_qs(urlparse(launch_url).query))

        launch_url = get_lti_1p3_launch_start_url(launch_data, dl_content_id="1", resolved=resolved)

        parameters = parse_qs(urlparse(launch_url).query)
        launch_data = get_data_from_cache(parameters.get("lti_message_hint")[0])

        self.assertEqual(launch_data.message_type, "LtiResourceLinkRequest")
        self.assertEqual(launch_data.deep_linking_content_item_id, "1")


class TestGetLti1p3ContentUrl(Lti1P3TestCase):
    """
    Unit tests for get_lti_1p3_content_url API method.
    """
    def setUp(self):
        """
        Method to set up test data.
        """
        super().setUp()
        self.make_selected_registration()
        self.lti_config = self.make_placement_row(config_id=_test_config_id)

    def _get_lti_1p3_launch_data(self):
        return Lti1p3LaunchData(
            user_id="1",
            user_role="student",
            config_id=self.lti_config.config_id,
            resource_link_id="resource_link_id",
        )

    @patch("lti_consumer.api.get_lti_1p3_launch_start_url")
    def test_lti_content_presentation(self, mock_get_launch_url):
        """
        Check if the correct LTI content presentation is returned on a normal LTI Launch.
        """
        launch_data = self._get_lti_1p3_launch_data()

        mock_get_launch_url.return_value = 'test_url'
        self.assertEqual(get_lti_1p3_content_url(launch_data, resolve(self.xblock)), 'test_url')

    def test_lti_content_presentation_single_link(self):
        """
        Check if the correct LTI content presentation is returned if a `ltiResourceLink`
        content type is present.
        """
        launch_data = self._get_lti_1p3_launch_data()

        lti_content = LtiDlContentItem.objects.create(
            lti_configuration=self.lti_config,
            content_type=LtiDlContentItem.LTI_RESOURCE_LINK,
            attributes={},
        )

        launch_url = get_lti_1p3_content_url(launch_data, resolve(self.xblock))

        parameters = parse_qs(urlparse(launch_url).query)
        launch_data = get_data_from_cache(parameters.get("lti_message_hint")[0])

        self.assertEqual(lti_content.id, launch_data.deep_linking_content_item_id)
        self.assertEqual(launch_data.message_type, "LtiResourceLinkRequest")

    def test_lti_content_presentation_multiple_links(self):
        """
        Check if the correct LTI content presentation is returned if multiple LTI DL
        content items are set up.
        """
        launch_data = self._get_lti_1p3_launch_data()

        launch_data_key = get_cache_key(
            app="lti",
            key="launch_data",
            user_id=launch_data.user_id,
            resource_link_id=launch_data.resource_link_id
        )

        for _ in range(3):
            LtiDlContentItem.objects.create(
                lti_configuration=self.lti_config,
                content_type=LtiDlContentItem.IMAGE,
                attributes={},
            )

        self.assertIn(
            f"/api/lti_consumer/v1/lti/{self.lti_config.id}/lti-dl/content?launch_data_key={launch_data_key}",
            get_lti_1p3_content_url(launch_data, resolve(self.xblock)),
        )


class TestGetLtiDlContentItemData(Lti1P3TestCase):
    """
    Unit tests for get_deep_linking_data API method.
    """
    def setUp(self):
        """
        Set up an empty block configuration.
        """
        super().setUp()
        self.lti_config = LtiConfiguration.objects.create(
            location='block-v1:course+test+2020+type@problem+block@test',
        )

    def test_lti_retrieve_content_item(self):
        """
        Check if the API return the right content item.
        """
        content_item = LtiDlContentItem.objects.create(
            lti_configuration=self.lti_config,
            content_type=LtiDlContentItem.LTI_RESOURCE_LINK,
            attributes={"test": "test"},
        )

        data = get_deep_linking_data(content_item.id, self.lti_config.config_id)

        self.assertEqual(
            data,
            {"test": "test"},
        )

    def test_only_related_lti_contents(self):
        """
        Check if the API fails if trying to retrieve a content item
        that the LtiConfiguration doesn't own.
        """
        content_item = LtiDlContentItem.objects.create(
            lti_configuration=None,
            content_type=LtiDlContentItem.LTI_RESOURCE_LINK,
            attributes={"test": "test"},
        )

        with self.assertRaises(Exception):
            get_deep_linking_data(content_item.id, self.lti_config.config_id)


class TestGetEndAssessmentReturn(TestCase):
    """
    Unit tests for get_end_assessment_return API method.
    """
    def setUp(self):
        # Patch internal method to avoid calls to modulestore
        super().setUp()
        patcher = patch(
            'lti_consumer.models.LtiConfiguration.get_lti_consumer',
        )
        self.addCleanup(patcher.stop)

    @patch('lti_consumer.api.get_data_from_cache')
    def test_get_end_assessment_return(self, mock_get_data_from_cache):
        """Ensures get_end_assessment_return returns whatever is in the cache."""

        get_data_from_cache_return_value = "end_assessment_return"

        mock_get_data_from_cache.return_value = get_data_from_cache_return_value

        self.assertEqual(get_end_assessment_return("user_id", "resource_link_id"), get_data_from_cache_return_value)

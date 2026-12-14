"""
Unit tests for LTI models.
"""
import json
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from unittest.mock import call, patch

import ddt
from ccx_keys.locator import CCXBlockUsageLocator
from Cryptodome.PublicKey import RSA
from django.core.exceptions import ValidationError
from django.test import TestCase
from edx_django_utils.cache import RequestCache
from opaque_keys.edx.locator import CourseLocator

from lti_consumer.exceptions import (
    ReusableConfigurationUnavailable,
    UnboundSelection,
    UnsupportedVersion,
)
from lti_consumer.lti_1p1.consumer import LtiConsumer1p1
from lti_consumer.lti_1p3.consumer import LtiAdvantageConsumer
from lti_consumer.lti_xblock import LtiConsumerXBlock
from lti_consumer.models import (
    CourseAllowPIISharingInLTIFlag,
    Lti1p3Passport,
    LtiAgsLineItem,
    LtiAgsScore,
    LtiConfiguration,
    LtiDlContentItem,
    ReusableLtiConfiguration,
)
from lti_consumer.resolver import ResolvedPlacement, resolve
from lti_consumer.tests.test_utils import TestBaseWithPatch, make_reusable_configuration, make_xblock

LAUNCH_URL = 'http://tool.example/launch'
DEEP_LINK_URL = 'http://tool.example/deep-link/launch'


def resolved_placement(configuration, version=None, **settings):
    """Return the resolution the model consumes for one saved registration.

    The resolver owns how the full settings dictionary is built and is tested there. These
    tests pin the model's side of the contract: it takes the version and identity from the
    resolution's registration and reads only the two allowlisted launch URL keys.
    """
    values = {'launch_url': LAUNCH_URL, 'lti_1p3_launch_url': LAUNCH_URL}
    values.update(settings)
    return ResolvedPlacement(
        configuration=configuration,
        version=version or configuration.version,
        external=False,
        settings=values,
    )


@ddt.ddt
class TestLtiConfigurationModel(TestBaseWithPatch):
    """
    Unit tests for LtiConfiguration model methods.
    """
    def setUp(self):
        super().setUp()

        # Generate RSA and save exports
        rsa_key = RSA.generate(2048)
        self.public_key = rsa_key.publickey().export_key()

        self.xblock_attributes = {
            'lti_version': 'lti_1p3',
            'lti_1p3_launch_url': LAUNCH_URL,
            'lti_1p3_oidc_url': 'http://tool.example/oidc',
            # We need to set the values below because they are not automatically
            # generated until the user selects `lti_version == 'lti_1p3'` on the
            # Studio configuration view.
            'lti_1p3_tool_public_key': self.public_key,
            'lti_advantage_ags_mode': 'programmatic',
            'lti_advantage_deep_linking_enabled': True,
        }
        self.xblock = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)
        self.xblock_1 = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)
        self.xblock_2 = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)
        self.xblock_3 = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)

        patcher = patch(
            'lti_consumer.plugin.compat.load_enough_xblock',
        )
        self.addCleanup(patcher.stop)
        self._load_block_patch = patcher.start()
        self._load_block_patch.return_value = self.xblock

        published_patcher = patch(
            'lti_consumer.plugin.compat.load_published_xblock',
        )
        self.addCleanup(published_patcher.stop)
        self._published_block_patch = published_patcher.start()
        self._published_block_patch.return_value = self.xblock

        # Runtime identity, keys and binding live on the reusable configurations only.
        self.reusable_configuration = make_reusable_configuration(
            lti_1p3_launch_url=LAUNCH_URL,
            lti_1p3_tool_public_key=self.public_key.decode(),
        )
        self.reusable_configuration_db = make_reusable_configuration(
            name='Database reusable configuration',
            lti_1p3_client_id='database-client-id',
            lti_1p3_launch_url=LAUNCH_URL,
            lti_1p3_tool_public_key=self.public_key.decode(),
        )

        # Creates an LTI configuration objects for testing
        self.lti_1p1_config = LtiConfiguration.objects.create(
            location=self.xblock.scope_ids.usage_id,
            version=LtiConfiguration.LTI_1P1
        )

        self.lti_1p3_config = LtiConfiguration.objects.create(
            location=self.xblock_1.scope_ids.usage_id,
            version=LtiConfiguration.LTI_1P3,
            reusable_configuration=self.reusable_configuration,
        )

        self.lti_1p3_config_db = LtiConfiguration.objects.create(
            location=self.xblock_2.scope_ids.usage_id,
            version=LtiConfiguration.LTI_1P3,
            config_store=LtiConfiguration.CONFIG_ON_DB,
            lti_advantage_ags_mode='programmatic',
            lti_advantage_deep_linking_enabled=True,
            reusable_configuration=self.reusable_configuration_db,
        )

        self.lti_1p3_config_external = LtiConfiguration.objects.create(
            version=LtiConfiguration.LTI_1P3,
            config_store=LtiConfiguration.CONFIG_EXTERNAL,
            external_id='test:external',
            location=self.xblock_3.scope_ids.usage_id,
        )

        self.lti_1p1_external = LtiConfiguration.objects.create(
            version=LtiConfiguration.LTI_1P1,
            config_store=LtiConfiguration.CONFIG_EXTERNAL,
            external_id="test-external-id"
        )

    def resolved_external(self, external_config_id='test:external', version=LtiConfiguration.LTI_1P3):
        """Return the resolution an external placement reports: no registration, authored inputs."""
        return ResolvedPlacement(
            configuration=None,
            version=version,
            external=True,
            settings={},
            external_config_id=external_config_id,
        )

    @patch("lti_consumer.models.LtiConfiguration._get_lti_1p3_consumer")
    @patch("lti_consumer.models.LtiConfiguration._get_lti_1p1_consumer")
    def test_get_lti_consumer(self, lti_1p1_mock, lti_1p3_mock):
        """
        Check if the correct LTI consumer is returned.
        """
        resolved_1p1 = resolved_placement(self.reusable_configuration, version=LtiConfiguration.LTI_1P1)
        self.lti_1p3_config.get_lti_consumer(resolved_1p1)
        lti_1p1_mock.assert_called_once_with(resolved_1p1)
        lti_1p3_mock.assert_not_called()

        resolved_1p3 = resolved_placement(self.reusable_configuration)
        self.lti_1p1_config.get_lti_consumer(resolved_1p3)
        lti_1p3_mock.assert_called_once_with(resolved_1p3, seed_declarative_line_item=True)
        lti_1p1_mock.assert_called_once()

    def test_an_unrecognized_stored_config_store_cannot_select_a_consumer(self):
        """
        An unknown stored config_store value has no effect.

        The stored selection used to raise NotImplementedError for an unknown value. Now
        the resolved version alone picks the builder.
        """
        self.lti_1p3_config.config_store = 'edX'
        resolved = resolved_placement(self.reusable_configuration)

        with patch.object(LtiConfiguration, '_get_lti_1p3_consumer') as lti_1p3_mock:
            self.lti_1p3_config.get_lti_consumer(resolved)

        lti_1p3_mock.assert_called_once_with(resolved, seed_declarative_line_item=True)

    def test_an_external_placement_without_an_authored_external_id_fails_closed(self):
        """
        A blank authored provider reference is a typed failure, never a read of every config.

        The row's stored copy is not a fallback: a runtime read selects the provider from the
        content's authored reference, and the filter with no ID would return every
        configuration as if it were this placement's.
        """
        with patch('lti_consumer.models.get_external_config_from_filter') as filter_mock:
            with self.assertRaises(ReusableConfigurationUnavailable):
                self.lti_1p1_external.get_lti_consumer(self.resolved_external(external_config_id=''))

        filter_mock.assert_not_called()

    def test_the_row_only_external_compatibility_read_keeps_its_blank_id_guard(self):
        """The row-only compatibility read still denies a row carrying no stored provider."""
        self.lti_1p1_external.external_id = None
        self.lti_1p1_external.save()

        with patch('lti_consumer.models.get_external_config_from_filter') as filter_mock:
            with self.assertRaises(ReusableConfigurationUnavailable):
                self.lti_1p1_external.get_external_version()

        filter_mock.assert_not_called()

    @patch("lti_consumer.models.LtiConsumer1p1")
    @patch("lti_consumer.models.get_external_config_from_filter")
    def test_get_lti_consumer_calls_filters_to_get_external_config(self, mock_filter, mock_consumer):
        """
        Check when get_lti_consumer is called on an object with config type set to external
        the configuration is fetched using the filters
        """
        mock_filter.return_value = {
            "lti_1p1_client_key": "client_key",
            "lti_1p1_client_secret": "secret",
            "lti_1p1_launch_url": "https://example.com"
        }
        mock_consumer.return_value = "consumer"

        with self.assertNumQueries(0):
            self.assertEqual(
                self.lti_1p1_external.get_lti_consumer(
                    self.resolved_external(version=LtiConfiguration.LTI_1P1),
                ),
                "consumer",
            )

        # The authored reference selects the provider; this row stores another one.
        mock_filter.assert_called_once_with({}, "test:external")
        mock_consumer.assert_called_once_with("https://example.com", "client_key", "secret")

    @patch("lti_consumer.models.external_multiple_launch_urls_enabled", return_value=False)
    @patch("lti_consumer.models.LtiConsumer1p1")
    @patch("lti_consumer.models.build_lti_1p3_consumer")
    @patch("lti_consumer.models.get_external_config_from_filter")
    def test_get_lti_consumer_external_config_version_takes_priority(
        self, mock_filter, mock_build, mock_1p1, _multiple_launch_urls
    ):
        """
        The provider's own version selects the consumer for an external placement.
        """
        # External config returns LTI 1.3, even though the row and the branch say LTI 1.1.
        mock_filter.return_value = {
            "version": LtiConfiguration.LTI_1P3,
            "lti_1p3_client_id": "test-client",
        }
        mock_build.return_value = "lti_1p3_consumer"
        # The block-level multiple-launch-URLs feature is read from the placement's course.
        self.lti_1p1_external.location = 'block-v1:course+test+2020+type@problem+block@external-1p1'

        result = self.lti_1p1_external.get_lti_consumer(
            self.resolved_external(version=LtiConfiguration.LTI_1P1),
        )

        self.assertEqual(result, "lti_1p3_consumer")
        mock_build.assert_called_once()
        self.assertIs(mock_build.call_args.args[0], LtiAdvantageConsumer)
        mock_1p1.assert_not_called()
        mock_filter.assert_called_once_with({}, "test:external")

    @patch("lti_consumer.models.LtiConsumer1p1")
    @patch("lti_consumer.models.get_external_config_from_filter")
    def test_a_provider_without_a_version_uses_the_authored_version_not_the_row(
        self, mock_filter, mock_consumer
    ):
        """
        An unversioned provider leaves the version the branch authors, never the stored column.

        Nothing keeps the row's version current, so it cannot decide what an external
        placement's launch dispatches as.
        """
        mock_filter.return_value = {
            "lti_1p1_client_key": "client_key",
            "lti_1p1_client_secret": "secret",
            "lti_1p1_launch_url": "https://example.com",
        }
        mock_consumer.return_value = "consumer"
        # The row's stale column says 1.3 while the authored branch says 1.1.
        self.lti_1p1_external.version = LtiConfiguration.LTI_1P3
        self.lti_1p1_external.save()

        consumer = self.lti_1p1_external.get_lti_consumer(
            self.resolved_external(version=LtiConfiguration.LTI_1P1),
        )

        self.assertEqual(consumer, "consumer")
        mock_consumer.assert_called_once_with("https://example.com", "client_key", "secret")

    @patch("lti_consumer.models.get_external_config_from_filter")
    def test_get_external_version_falls_back_on_external_without_version(
        self, mock_filter
    ):
        """
        The row-only compatibility read keeps the stored version as its fallback.

        Runtime reads take the authored version instead; this pins the legacy API only.
        """
        mock_filter.return_value = {"lti_1p3_client_id": "test"}
        config = LtiConfiguration.objects.create(
            version=LtiConfiguration.LTI_1P1,
            config_store=LtiConfiguration.CONFIG_EXTERNAL,
            external_id="test:x",
            location='block-v1:course+test+2020+type@problem+block@effver-fallback',
        )
        self.assertEqual(config.get_external_version(), LtiConfiguration.LTI_1P1)

    def test_repr(self):
        """
        Test String representation of model.
        """
        dummy_location = 'block-v1:course+test+2020+type@problem+block@test'
        lti_config = LtiConfiguration.objects.create(
            location=dummy_location,
            version=LtiConfiguration.LTI_1P3
        )

        self.assertEqual(
            str(lti_config),
            f"[CONFIG_ON_XBLOCK] lti_1p3 - {dummy_location}"
        )

    @patch('lti_consumer.models.get_external_config_from_filter')
    def test_lti_consumer_ags_enabled(self, filter_mock):
        """
        Check if LTI AGS is properly included when block is graded.

        The registration owns the AGS mode: the external provider's value, the block's
        value and the placement's stored value are all present and none of them is read.
        """
        filter_mock.return_value = {'lti_advantage_ags_mode': 'external'}
        self.reusable_configuration.lti_advantage_ags_mode = 'programmatic'
        self.reusable_configuration.save()
        self.xblock.lti_advantage_ags_mode = 'disabled'
        config = self.lti_1p3_config

        # Get LTI 1.3 consumer
        consumer = config.get_lti_consumer(resolved_placement(self.reusable_configuration))

        # Check that LTI claim was included in extra claims
        self.assertEqual(
            consumer.extra_claims,
            {
                'https://purl.imsglobal.org/spec/lti-ags/claim/endpoint':
                {
                    'scope': [
                        'https://purl.imsglobal.org/spec/lti-ags/scope/lineitem',
                        'https://purl.imsglobal.org/spec/lti-ags/scope/result.readonly',
                        'https://purl.imsglobal.org/spec/lti-ags/scope/score',
                    ],
                    'lineitems': f'https://example.com/api/lti_consumer/v1/lti/{config.id}/lti-ags',
                }
            }
        )

    @patch('lti_consumer.models.get_external_config_from_filter')
    @patch('lti_consumer.models.external_multiple_launch_urls_enabled')
    def test_lti_consumer_ags_enabled_for_external_config(self, multiple_launch_urls_mock, filter_mock):
        """
        An external configuration still supplies the AGS mode the consumer publishes.
        """
        multiple_launch_urls_mock.return_value = False
        filter_mock.return_value = {
            'lti_1p3_launch_url': LAUNCH_URL,
            'lti_advantage_ags_mode': 'programmatic',
        }
        config = self.lti_1p3_config_external

        consumer = config.get_lti_consumer(self.resolved_external())

        self.assertEqual(
            consumer.extra_claims,
            {
                'https://purl.imsglobal.org/spec/lti-ags/claim/endpoint':
                {
                    'scope': [
                        'https://purl.imsglobal.org/spec/lti-ags/scope/lineitem',
                        'https://purl.imsglobal.org/spec/lti-ags/scope/result.readonly',
                        'https://purl.imsglobal.org/spec/lti-ags/scope/score',
                    ],
                    'lineitems': f'https://example.com/api/lti_consumer/v1/lti/{config.id}/lti-ags',
                }
            }
        )

    def test_get_lti_advantage_ags_mode(self):
        """
        Check if LTI AGS is properly returned.

        The registration's mode wins over the block's and the placement's stored one.
        """
        self.reusable_configuration_db.lti_advantage_ags_mode = 'programmatic'
        self.reusable_configuration_db.save()
        self.xblock.lti_advantage_ags_mode = 'XBlock'
        self.lti_1p3_config_db.lti_advantage_ags_mode = 'disabled'
        self.lti_1p3_config_db.save()

        self.assertEqual(
            self.lti_1p3_config_db.get_lti_advantage_ags_mode(
                resolved_placement(self.reusable_configuration_db),
            ),
            'programmatic',
        )

    @patch('lti_consumer.models.get_external_config_from_filter')
    def test_get_lti_advantage_ags_mode_for_external_config(self, filter_mock):
        """
        An external configuration keeps supplying its own AGS mode.
        """
        filter_mock.return_value = {'lti_advantage_ags_mode': 'external'}

        self.assertEqual(
            self.lti_1p3_config_external.get_lti_advantage_ags_mode(self.resolved_external()),
            'external',
        )

    @patch('lti_consumer.models.get_external_config_from_filter')
    def test_lti_consumer_ags_declarative(self, filter_mock):
        """
        Check that a LineItem is created if AGS is set to the declarative mode.
        """
        filter_mock.return_value = {'lti_advantage_ags_mode': 'external'}
        self.reusable_configuration.lti_advantage_ags_mode = 'declarative'
        self.reusable_configuration.save()
        self.xblock.lti_advantage_ags_mode = 'disabled'

        # Include `start` and `due` dates
        self.xblock.start = datetime.now(timezone.utc)
        self.xblock.due = datetime.now(timezone.utc) + timedelta(days=2)

        # Get LTI 1.3 consumer
        config = self.lti_1p3_config

        consumer = config.get_lti_consumer(resolved_placement(self.reusable_configuration))

        # Check if lineitem was created
        self.assertEqual(LtiAgsLineItem.objects.count(), 1)
        lineitem = LtiAgsLineItem.objects.get()
        self.assertEqual(lineitem.start_date_time, self.xblock.start)
        self.assertEqual(lineitem.end_date_time, self.xblock.due)

        # Check that there's no LineItem write permission in the token
        ags_claim = consumer.extra_claims['https://purl.imsglobal.org/spec/lti-ags/claim/endpoint']
        self.assertNotIn(
            'https://purl.imsglobal.org/spec/lti-ags/scope/lineitem',
            ags_claim.get('scope')
        )
        self.assertIn(
            'https://purl.imsglobal.org/spec/lti-ags/scope/lineitem.readonly',
            ags_claim.get('scope')
        )

    def test_declarative_lineitem_uses_the_resolved_grading_settings(self):
        """
        The registration's allowlisted weight and display name label the LineItem.

        The block carries different values, and is only the source for the dates, which
        are not allowlisted.
        """
        self.reusable_configuration.lti_advantage_ags_mode = 'declarative'
        self.reusable_configuration.grade_weight = 7
        self.reusable_configuration.display_name = 'Registration display name'
        self.reusable_configuration.save()
        self.xblock.weight = 2
        self.xblock.display_name = 'Block display name'
        self.xblock.start = datetime.now(timezone.utc)
        self.xblock.due = datetime.now(timezone.utc) + timedelta(days=2)

        self.lti_1p3_config.get_lti_consumer(
            resolved_placement(
                self.reusable_configuration,
                weight=7,
                display_name='Registration display name',
            ),
        )

        lineitem = LtiAgsLineItem.objects.get()
        self.assertEqual(lineitem.score_maximum, 7)
        self.assertEqual(lineitem.label, 'Registration display name')
        self.assertEqual(lineitem.start_date_time, self.xblock.start)
        self.assertEqual(lineitem.end_date_time, self.xblock.due)

    def test_a_long_registration_name_seeds_a_valid_lineitem_label(self):
        """
        A registration name longer than the LineItem column still launches.

        The seeded label is bounded to the column limit; the registration name itself
        stays exactly as authored.
        """
        label_max_length = LtiAgsLineItem._meta.get_field('label').max_length
        long_name = 'Registration ' + ('x' * 200)
        self.reusable_configuration.lti_advantage_ags_mode = 'declarative'
        self.reusable_configuration.display_name = long_name
        self.reusable_configuration.save()
        self.xblock.display_name = 'Block display name'
        self.xblock.start = datetime.now(timezone.utc)
        self.xblock.due = datetime.now(timezone.utc) + timedelta(days=2)

        self.lti_1p3_config.get_lti_consumer(
            resolved_placement(self.reusable_configuration, display_name=long_name),
        )

        lineitem = LtiAgsLineItem.objects.get()
        self.assertEqual(lineitem.label, long_name[:label_max_length])
        self.assertEqual(len(lineitem.label), label_max_length)
        self.reusable_configuration.refresh_from_db()
        self.assertEqual(self.reusable_configuration.display_name, long_name)

    def test_declarative_lineitem_keeps_a_falsy_resolved_value(self):
        """
        An explicit zero weight and blank display name are authoritative, not the block's.

        The resolved settings decide by key presence, so a falsy value is never replaced
        by the block's non-zero weight or non-blank name.
        """
        self.reusable_configuration.lti_advantage_ags_mode = 'declarative'
        self.reusable_configuration.grade_weight = 5.0
        self.reusable_configuration.display_name = 'Registration display name'
        self.reusable_configuration.save()
        self.xblock.weight = 2
        self.xblock.display_name = 'Block display name'

        self.lti_1p3_config.get_lti_consumer(
            resolved_placement(self.reusable_configuration, weight=0, display_name=''),
        )

        lineitem = LtiAgsLineItem.objects.get()
        self.assertEqual(lineitem.score_maximum, 0)
        self.assertEqual(lineitem.label, '')

    def test_declarative_lineitem_is_reused_instead_of_recreated(self):
        """An existing LineItem is reused; a later build does not relabel or recreate it."""
        self.reusable_configuration.lti_advantage_ags_mode = 'declarative'
        self.reusable_configuration.save()
        existing = LtiAgsLineItem.objects.create(
            lti_configuration=self.lti_1p3_config,
            resource_id=str(self.lti_1p3_config.location),
            resource_link_id=self.lti_1p3_config.location,
            label='Existing label',
            score_maximum=4.0,
        )

        self.lti_1p3_config.get_lti_consumer(
            resolved_placement(self.reusable_configuration, weight=7, display_name='New label'),
        )

        self.assertEqual(LtiAgsLineItem.objects.count(), 1)
        existing.refresh_from_db()
        self.assertEqual(existing.label, 'Existing label')
        self.assertEqual(existing.score_maximum, 4.0)

    def test_a_preview_build_does_not_seed_the_declarative_line_item(self):
        """
        A branch the published callbacks do not serve never creates the shared LineItem.

        The preview tool still enables the service, and the next published build creates
        the row with the published weight and label, so a draft title or weight can never
        become the shared declarative label.
        """
        self.reusable_configuration.lti_advantage_ags_mode = 'declarative'
        self.reusable_configuration.grade_weight = 7
        self.reusable_configuration.display_name = 'Published label'
        self.reusable_configuration.save()
        self.xblock.weight = 2
        self.xblock.display_name = 'Draft label'
        self.xblock.start = datetime.now(timezone.utc)
        self.xblock.due = datetime.now(timezone.utc) + timedelta(days=2)

        preview = self.lti_1p3_config.get_lti_consumer(
            resolved_placement(self.reusable_configuration, weight=2, display_name='Draft label'),
            seed_declarative_line_item=False,
        )

        self.assertEqual(LtiAgsLineItem.objects.count(), 0)
        ags_claim = preview.extra_claims['https://purl.imsglobal.org/spec/lti-ags/claim/endpoint']
        self.assertIn(
            'https://purl.imsglobal.org/spec/lti-ags/scope/lineitem.readonly',
            ags_claim.get('scope')
        )

        self.lti_1p3_config.get_lti_consumer(
            resolved_placement(self.reusable_configuration, weight=7, display_name='Published label'),
        )

        lineitem = LtiAgsLineItem.objects.get()
        self.assertEqual(lineitem.score_maximum, 7)
        self.assertEqual(lineitem.label, 'Published label')

    def test_a_preview_build_reuses_an_existing_declarative_line_item(self):
        """A preview build reads an existing row; only creation of a new one is withheld."""
        self.reusable_configuration.lti_advantage_ags_mode = 'declarative'
        self.reusable_configuration.save()
        existing = LtiAgsLineItem.objects.create(
            lti_configuration=self.lti_1p3_config,
            resource_id=str(self.lti_1p3_config.location),
            resource_link_id=self.lti_1p3_config.location,
            label='Existing label',
            score_maximum=4.0,
        )

        self.lti_1p3_config.get_lti_consumer(
            resolved_placement(self.reusable_configuration, weight=9, display_name='Draft label'),
            seed_declarative_line_item=False,
        )

        self.assertEqual(LtiAgsLineItem.objects.count(), 1)
        existing.refresh_from_db()
        self.assertEqual(existing.label, 'Existing label')
        self.assertEqual(existing.score_maximum, 4.0)

    def test_the_declarative_lineitem_takes_the_published_dates(self):
        """
        The shared LineItem is seeded from the published branch, never from the draft.

        The dates are content values the allowlist does not carry; the draft's own dates
        are what a Studio preview or an LMS staff preview would show.
        """
        self.reusable_configuration.lti_advantage_ags_mode = 'declarative'
        self.reusable_configuration.save()
        published_start = datetime.now(timezone.utc)
        published_due = published_start + timedelta(days=5)
        published = make_xblock('lti_consumer', LtiConsumerXBlock, {
            **self.xblock_attributes,
            'start': published_start,
            'due': published_due,
        })
        self._published_block_patch.return_value = published
        self.xblock.start = published_start - timedelta(days=5)
        self.xblock.due = published_start - timedelta(days=1)

        self.lti_1p3_config.get_lti_consumer(resolved_placement(self.reusable_configuration))

        lineitem = LtiAgsLineItem.objects.get()
        self.assertEqual(lineitem.start_date_time, published_start)
        self.assertEqual(lineitem.end_date_time, published_due)

    def test_a_row_without_a_published_block_keeps_no_declarative_lineitem(self):
        """A row with no published content seeds no shared LineItem; a later build can."""
        self.reusable_configuration.lti_advantage_ags_mode = 'declarative'
        self.reusable_configuration.save()
        self._published_block_patch.return_value = None

        consumer = self.lti_1p3_config.get_lti_consumer(resolved_placement(self.reusable_configuration))

        self.assertIsNotNone(consumer)
        self.assertEqual(LtiAgsLineItem.objects.count(), 0)

    @patch('lti_consumer.models.get_external_config_from_filter')
    @patch('lti_consumer.models.external_multiple_launch_urls_enabled')
    def test_an_external_preview_build_does_not_seed_the_declarative_line_item(
        self, multiple_launch_urls_mock, filter_mock,
    ):
        """An external configuration's preview build withholds the shared LineItem too."""
        multiple_launch_urls_mock.return_value = False
        filter_mock.return_value = {
            'lti_1p3_launch_url': LAUNCH_URL,
            'lti_advantage_ags_mode': 'declarative',
        }
        self.xblock.weight = 3.0
        self.xblock.display_name = 'Block display name'

        self.lti_1p3_config_external.get_lti_consumer(
            self.resolved_external(),
            seed_declarative_line_item=False,
        )

        self.assertEqual(LtiAgsLineItem.objects.count(), 0)

    @patch('lti_consumer.models.get_external_config_from_filter')
    @patch('lti_consumer.models.external_multiple_launch_urls_enabled')
    def test_lti_consumer_ags_declarative_for_external_config(self, multiple_launch_urls_mock, filter_mock):
        """
        An external configuration's declarative mode still creates the block's LineItem.
        """
        multiple_launch_urls_mock.return_value = False
        filter_mock.return_value = {
            'lti_1p3_launch_url': LAUNCH_URL,
            'lti_advantage_ags_mode': 'declarative',
        }
        self.xblock.start = datetime.now(timezone.utc)
        self.xblock.due = datetime.now(timezone.utc) + timedelta(days=2)
        self.xblock.weight = 3.0
        self.xblock.display_name = 'Block display name'

        consumer = self.lti_1p3_config_external.get_lti_consumer(self.resolved_external())

        self.assertEqual(LtiAgsLineItem.objects.count(), 1)
        lineitem = LtiAgsLineItem.objects.get()
        self.assertEqual(lineitem.start_date_time, self.xblock.start)
        self.assertEqual(lineitem.end_date_time, self.xblock.due)
        # An external configuration keeps its block-sourced grading defaults.
        self.assertEqual(lineitem.score_maximum, 3.0)
        self.assertEqual(lineitem.label, 'Block display name')
        ags_claim = consumer.extra_claims['https://purl.imsglobal.org/spec/lti-ags/claim/endpoint']
        self.assertIn(
            'https://purl.imsglobal.org/spec/lti-ags/scope/lineitem.readonly',
            ags_claim.get('scope')
        )

    @patch('lti_consumer.models.get_external_config_from_filter')
    @patch('lti_consumer.models.external_multiple_launch_urls_enabled')
    def test_a_long_block_name_seeds_a_valid_external_lineitem_label(
        self, multiple_launch_urls_mock, filter_mock,
    ):
        """A long block display name is bounded for the external branch too."""
        label_max_length = LtiAgsLineItem._meta.get_field('label').max_length
        long_name = 'Block ' + ('y' * 200)
        multiple_launch_urls_mock.return_value = False
        filter_mock.return_value = {
            'lti_1p3_launch_url': LAUNCH_URL,
            'lti_advantage_ags_mode': 'declarative',
        }
        self.xblock.display_name = long_name
        self.xblock.start = datetime.now(timezone.utc)
        self.xblock.due = datetime.now(timezone.utc) + timedelta(days=2)

        self.lti_1p3_config_external.get_lti_consumer(self.resolved_external())

        lineitem = LtiAgsLineItem.objects.get()
        self.assertEqual(lineitem.label, long_name[:label_max_length])
        self.assertEqual(len(lineitem.label), label_max_length)
        self.assertEqual(self.xblock.display_name, long_name)

    def test_lti_consumer_deep_linking_enabled(self):
        """
        Check if LTI DL is properly instanced when configured on the registration.
        """
        self.reusable_configuration.lti_advantage_deep_linking_enabled = True
        self.reusable_configuration.save()

        # Get LTI 1.3 consumer
        consumer = self.lti_1p3_config.get_lti_consumer(
            resolved_placement(self.reusable_configuration),
        )

        # Check that LTI DL class is instanced.
        self.assertTrue(consumer.dl)

    @patch('lti_consumer.models.get_external_config_from_filter')
    @patch('lti_consumer.models.external_multiple_launch_urls_enabled')
    def test_lti_consumer_deep_linking_enabled_for_external_config(
        self, multiple_launch_urls_mock, filter_mock,
    ):
        """
        Check that an external configuration's DL setting is instanced.
        """
        multiple_launch_urls_mock.return_value = False
        filter_mock.return_value = {
            'lti_1p3_launch_url': LAUNCH_URL,
            'lti_advantage_deep_linking_enabled': True,
            'lti_advantage_deep_linking_launch_url': DEEP_LINK_URL,
        }

        consumer = self.lti_1p3_config_external.get_lti_consumer(self.resolved_external())

        self.assertTrue(consumer.dl)

    def test_consumer_deep_linking_comes_from_the_registration(self):
        """
        The registration owns the DL switch and URL; the block and the stored row do not.

        The removed "stored source" selection no longer exists: every reusable placement
        reads the registration it resolved to, and the block and row carry different,
        conflicting values that must not be read.
        """
        self.reusable_configuration_db.lti_advantage_deep_linking_enabled = True
        self.reusable_configuration_db.lti_advantage_deep_linking_launch_url = 'http://registration.example/dl'
        self.reusable_configuration_db.save()
        self.xblock.lti_advantage_deep_linking_enabled = False
        self.xblock.lti_advantage_deep_linking_launch_url = 'http://block.example/dl'
        self.lti_1p3_config_db.lti_advantage_deep_linking_enabled = False
        self.lti_1p3_config_db.lti_advantage_deep_linking_launch_url = 'http://stored-row.example/dl'
        self.lti_1p3_config_db.save()

        consumer = self.lti_1p3_config_db.get_lti_consumer(
            resolved_placement(self.reusable_configuration_db),
        )

        self.assertEqual(consumer.dl.deep_linking_launch_url, 'http://registration.example/dl')

    def test_consumer_deep_linking_disabled_on_the_registration(self):
        """
        A registration that disables DL yields no service, whatever the block enables.
        """
        self.reusable_configuration.lti_advantage_deep_linking_enabled = False
        self.reusable_configuration.save()
        self.xblock.lti_advantage_deep_linking_enabled = True
        self.xblock.lti_advantage_deep_linking_launch_url = 'http://block.example/dl'

        consumer = self.lti_1p3_config.get_lti_consumer(
            resolved_placement(self.reusable_configuration),
        )

        self.assertIsNone(consumer.dl)

    def test_unsupported_advantage_services_are_skipped(self):
        """
        Check that a consumer implementation without DL or NRPS support does not fail a build.
        """
        self.reusable_configuration_db.lti_advantage_ags_mode = LtiConfiguration.LTI_ADVANTAGE_AGS_DISABLED
        self.reusable_configuration_db.lti_advantage_deep_linking_enabled = True
        self.reusable_configuration_db.lti_advantage_enable_nrps = True
        self.reusable_configuration_db.save()

        with patch.object(LtiAdvantageConsumer, 'enable_deep_linking', side_effect=NotImplementedError), \
                patch.object(LtiAdvantageConsumer, 'enable_nrps', side_effect=NotImplementedError):
            consumer = self.lti_1p3_config_db.get_lti_consumer(
                resolved_placement(self.reusable_configuration_db),
            )

        # The build still returns a consumer, and neither unsupported service is set up.
        self.assertIsInstance(consumer, LtiAdvantageConsumer)
        self.assertIsNone(consumer.dl)
        self.assertIsNone(consumer.nrps)

    def test_get_lti_advantage_nrps_enabled(self):
        """
        Check the NRPS enable flag comes from the registration, not the block.
        """
        self.reusable_configuration_db.lti_advantage_enable_nrps = True
        self.reusable_configuration_db.save()
        self.xblock.lti_advantage_enable_nrps = False

        self.assertTrue(
            self.lti_1p3_config_db.get_lti_advantage_nrps_enabled(
                resolved_placement(self.reusable_configuration_db),
            ),
        )

    @patch('lti_consumer.models.get_external_config_from_filter')
    def test_get_lti_advantage_nrps_enabled_for_external_config(self, filter_mock):
        """
        An external configuration keeps supplying its own NRPS flag.
        """
        filter_mock.return_value = {'lti_advantage_enable_nrps': True}

        self.assertTrue(
            self.lti_1p3_config_external.get_lti_advantage_nrps_enabled(self.resolved_external()),
        )

    def test_existing_blank_signing_material_is_never_repaired(self):
        """
        An existing row with blank signing material is denied instead of being written.
        """
        reusable_configuration = make_reusable_configuration(generate_keys=False)
        placement = LtiConfiguration.objects.create(
            version=LtiConfiguration.LTI_1P3,
            config_store=LtiConfiguration.CONFIG_ON_XBLOCK,
            location='block-v1:course+test+2020+type@problem+block@blank-keys',
            reusable_configuration=reusable_configuration,
        )

        with patch.object(ReusableLtiConfiguration, 'save') as save_mock:
            with self.assertRaises(ReusableConfigurationUnavailable):
                placement.get_lti_consumer(resolved_placement(reusable_configuration))
            save_mock.assert_not_called()

        reusable_configuration.refresh_from_db()
        self.assertFalse(reusable_configuration.lti_1p3_internal_private_key)
        self.assertFalse(reusable_configuration.lti_1p3_internal_public_jwk)

    @ddt.data(
        ('lti_1p3_client_id', None),
        ('lti_1p3_internal_private_key', ''),
        ('lti_1p3_internal_private_key_id', ''),
        ('lti_1p3_internal_public_jwk', ''),
        ('lti_1p3_internal_public_jwk', 'not-json'),
        ('lti_1p3_internal_public_jwk', '[]'),
        ('lti_1p3_internal_public_jwk', '{"keys": []}'),
        ('lti_1p3_tool_public_key', ''),
    )
    @ddt.unpack
    def test_incomplete_runtime_identity_is_denied_without_writes(self, field, value):
        """
        A stored component that is missing or malformed denies identity without a write.
        """
        ReusableLtiConfiguration.objects.filter(pk=self.reusable_configuration.pk).update(**{field: value})
        self.reusable_configuration.refresh_from_db()
        placement = LtiConfiguration.objects.get(pk=self.lti_1p3_config.pk)

        with patch.object(ReusableLtiConfiguration, 'save') as save_mock:
            with self.assertRaises(ReusableConfigurationUnavailable):
                placement.get_lti_consumer(resolved_placement(self.reusable_configuration))
            save_mock.assert_not_called()

    def test_public_jwk_must_match_the_signing_key(self):
        """
        A keyset that does not carry the stored signing key denies instead of publishing it.
        """
        other = make_reusable_configuration()
        ReusableLtiConfiguration.objects.filter(pk=self.reusable_configuration.pk).update(
            lti_1p3_internal_public_jwk=other.lti_1p3_internal_public_jwk,
        )
        self.reusable_configuration.refresh_from_db()
        placement = LtiConfiguration.objects.get(pk=self.lti_1p3_config.pk)

        with self.assertRaises(ReusableConfigurationUnavailable):
            placement.get_lti_consumer(resolved_placement(self.reusable_configuration))

    def test_unparsable_signing_key_is_denied(self):
        """
        A stored private key that cannot be parsed is denied rather than regenerated.
        """
        ReusableLtiConfiguration.objects.filter(pk=self.reusable_configuration.pk).update(
            lti_1p3_internal_private_key='not-a-private-key',
        )
        self.reusable_configuration.refresh_from_db()
        placement = LtiConfiguration.objects.get(pk=self.lti_1p3_config.pk)

        with self.assertRaises(ReusableConfigurationUnavailable):
            placement.get_lti_consumer(resolved_placement(self.reusable_configuration))

    def test_encrypted_signing_key_is_denied_without_writes(self):
        """
        A password-encrypted PEM is unusable without a password and is denied without writes.
        """
        encrypted_key = RSA.generate(2048).export_key('PEM', passphrase='secret').decode()
        ReusableLtiConfiguration.objects.filter(pk=self.reusable_configuration.pk).update(
            lti_1p3_internal_private_key=encrypted_key,
        )
        self.reusable_configuration.refresh_from_db()
        placement = LtiConfiguration.objects.get(pk=self.lti_1p3_config.pk)

        with patch.object(ReusableLtiConfiguration, 'save') as save_mock:
            with self.assertRaises(ReusableConfigurationUnavailable):
                placement.get_lti_consumer(resolved_placement(self.reusable_configuration))
            save_mock.assert_not_called()

    def test_public_only_signing_key_is_denied_without_writes(self):
        """
        A valid public-only PEM in the signing-key field is denied, not treated as a private key.
        """
        ReusableLtiConfiguration.objects.filter(pk=self.reusable_configuration.pk).update(
            lti_1p3_internal_private_key=self.public_key.decode(),
        )
        self.reusable_configuration.refresh_from_db()
        placement = LtiConfiguration.objects.get(pk=self.lti_1p3_config.pk)

        with patch.object(ReusableLtiConfiguration, 'save') as save_mock:
            with self.assertRaises(ReusableConfigurationUnavailable):
                placement.get_lti_consumer(resolved_placement(self.reusable_configuration))
            save_mock.assert_not_called()

    def test_clean(self):
        self.lti_1p3_config.config_store = self.lti_1p3_config.CONFIG_ON_XBLOCK
        self.lti_1p3_config.location = None

        with self.assertRaises(ValidationError):
            self.lti_1p3_config.clean()

        self.lti_1p3_config.config_store = self.lti_1p3_config.CONFIG_EXTERNAL
        self.lti_1p3_config.external_id = None

        with self.assertRaises(ValidationError):
            self.lti_1p3_config.clean()

        self.lti_1p3_config.external_id = 'invalid-external-id'

        with self.assertRaises(ValidationError):
            self.lti_1p3_config.clean()

        self.lti_1p3_config.config_store = self.lti_1p3_config.CONFIG_ON_DB

        # The reusable registration refuses a public-key mode without a key.
        self.lti_1p3_config_db.reusable_configuration.lti_1p3_tool_key_mode = 'public_key'
        self.lti_1p3_config_db.reusable_configuration.lti_1p3_tool_public_key = ''

        with self.assertRaises(ValidationError):
            self.lti_1p3_config_db.reusable_configuration.full_clean()

        self.lti_1p3_config.lti_1p3_proctoring_enabled = True
        self.lti_1p3_config.external_id = 'test_id'

        for config_store in [self.lti_1p3_config.CONFIG_ON_XBLOCK, self.lti_1p3_config.CONFIG_EXTERNAL]:
            self.lti_1p3_config.config_store = config_store
            with self.assertRaises(ValidationError):
                self.lti_1p3_config.clean()

    def test_clean_requires_a_reusable_configuration_for_database_1p3(self):
        """
        A model-stored LTI 1.3 placement must be bound to a reusable configuration.
        """
        placement = LtiConfiguration(
            version=LtiConfiguration.LTI_1P3,
            config_store=LtiConfiguration.CONFIG_ON_DB,
            location='block-v1:course+test+2020+type@problem+block@unbound-clean',
        )

        with self.assertRaisesMessage(ValidationError, 'requires a reusable configuration'):
            placement.clean()

    def test_get_redirect_uris_default_to_the_registration_urls(self):
        """
        Default redirect URIs come from the registration, not the block or stored row.

        The block and the placement row carry different URLs here, so reading either
        source would show up in the result.
        """
        self.reusable_configuration_db.lti_1p3_launch_url = LAUNCH_URL
        self.reusable_configuration_db.lti_advantage_deep_linking_launch_url = DEEP_LINK_URL
        self.reusable_configuration_db.lti_1p3_redirect_uris = []
        self.reusable_configuration_db.save()
        self.xblock.lti_1p3_launch_url = 'http://block.example/launch'
        self.xblock.lti_advantage_deep_linking_launch_url = 'http://block.example/dl'
        self.lti_1p3_config_db.lti_1p3_launch_url = 'http://row.example/launch'
        self.lti_1p3_config_db.lti_advantage_deep_linking_launch_url = 'http://row.example/dl'
        self.lti_1p3_config_db.lti_1p3_redirect_uris = ['http://row.example/redirect']
        self.lti_1p3_config_db.save()

        assert self.lti_1p3_config_db.get_lti_1p3_redirect_uris(
            resolved_placement(self.reusable_configuration_db),
        ) == [LAUNCH_URL, DEEP_LINK_URL]

    def test_get_redirect_uris_prefer_the_registration_overrides(self):
        """A registration's pre-registered redirect URIs win over its launch URLs."""
        self.reusable_configuration_db.lti_1p3_redirect_uris = ['http://other.url']
        self.reusable_configuration_db.save()

        assert self.lti_1p3_config_db.get_lti_1p3_redirect_uris(
            resolved_placement(self.reusable_configuration_db),
        ) == ['http://other.url']

    @patch('lti_consumer.models.choose_lti_1p3_redirect_uris', return_value=None)
    @patch('lti_consumer.models.get_external_config_from_filter')
    def test_get_redirect_uris_with_external_config(
        self,
        get_external_config_from_filter_mock,
        choose_lti_1p3_redirect_uris,
    ):
        """
        Test get_redirect_uris with external configuration.
        """
        external_config = {
            'lti_1p3_redirect_uris': ['external-redirect-uris'],
            'lti_1p3_launch_url': LAUNCH_URL,
            'lti_advantage_deep_linking_launch_url': DEEP_LINK_URL,
        }
        get_external_config_from_filter_mock.return_value = external_config

        self.assertEqual(
            self.lti_1p3_config_external.get_lti_1p3_redirect_uris(self.resolved_external()),
            None,
        )
        get_external_config_from_filter_mock.assert_called_once_with({}, self.lti_1p3_config_external.external_id)
        choose_lti_1p3_redirect_uris.assert_called_once_with(
            external_config['lti_1p3_redirect_uris'],
            external_config['lti_1p3_launch_url'],
            external_config['lti_advantage_deep_linking_launch_url'],
        )

    def test_placement_creation_does_not_create_or_bind_a_registration(self):
        """
        Saving a placement never creates, attaches or edits a catalog registration.
        """
        xblock = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)
        xblock.lti_1p3_passport_id = ''
        self._load_block_patch.return_value = xblock
        before = ReusableLtiConfiguration.objects.count()

        with patch.object(xblock, 'save') as block_save_mock, \
                patch('lti_consumer.plugin.compat.save_xblock') as save_xblock_mock:
            config = LtiConfiguration.objects.create(
                location=xblock.scope_ids.usage_id,
                version=LtiConfiguration.LTI_1P3,
            )

        self.assertIsNone(config.reusable_configuration)
        self.assertEqual(ReusableLtiConfiguration.objects.count(), before)
        self.assertFalse(Lti1p3Passport.objects.exists())
        block_save_mock.assert_not_called()
        save_xblock_mock.assert_not_called()
        self.assertEqual(xblock.lti_1p3_passport_id, '')

    def test_orphan_block_uuid_is_not_attached_implicitly(self):
        """
        A persisted block UUID never attaches its catalog row on save or identity read.
        """
        configuration = make_reusable_configuration(name='Copied row')
        xblock = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)
        xblock.lti_1p3_passport_id = str(configuration.passport_id)
        self._load_block_patch.return_value = xblock
        before = ReusableLtiConfiguration.objects.count()

        placement = LtiConfiguration.objects.create(
            location=xblock.scope_ids.usage_id,
            version=LtiConfiguration.LTI_1P3,
        )

        with self.assertRaises(UnboundSelection):
            resolve(xblock)

        placement.refresh_from_db()
        self.assertIsNone(placement.reusable_configuration_id)
        self.assertEqual(ReusableLtiConfiguration.objects.count(), before)
        configuration.refresh_from_db()
        self.assertEqual(configuration.name, 'Copied row')

    def test_runtime_identity_and_keys_come_from_the_reusable_configuration(self):
        """
        A retained passport is never an identity fallback, even when a placement points at one.
        """
        passport = Lti1p3Passport.objects.create(
            lti_1p3_client_id='legacy-client-id',
            lti_1p3_tool_public_key='legacy-tool-key',
            lti_1p3_internal_private_key='legacy-private-key',
            lti_1p3_internal_private_key_id='legacy-key-id',
            lti_1p3_internal_public_jwk='{"keys": []}',
        )
        placement = LtiConfiguration.objects.create(
            location='block-v1:course+test+2020+type@problem+block@identity',
            version=LtiConfiguration.LTI_1P3,
            config_store=LtiConfiguration.CONFIG_ON_DB,
            lti_1p3_passport=passport,
            reusable_configuration=self.reusable_configuration_db,
        )

        # The block selects the registration by its passport ID; the legacy passport field
        # and the placement's own passport row are present and must not be read.
        xblock = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)
        xblock.lti_1p3_passport_id = str(passport.pk)
        xblock.reusable_configuration_id = str(self.reusable_configuration_db.passport_id)
        self._load_block_patch.return_value = xblock

        resolved = resolve(xblock)

        self.assertEqual(resolved.configuration.pk, self.reusable_configuration_db.pk)
        consumer = placement.get_lti_consumer(resolved)
        self.assertEqual(consumer.client_id, 'database-client-id')
        self.assertNotEqual(consumer.client_id, 'legacy-client-id')
        self.assertIsNotNone(consumer.key_handler.key)
        passport.refresh_from_db()
        self.assertEqual(passport.lti_1p3_client_id, 'legacy-client-id')

    def test_unbound_placement_denies_identity_without_writing(self):
        """
        An unbound placement denies identity and never creates or attaches a registration.

        Selection is the runtime's only identity source, so an unselected placement is
        refused before any model read.
        """
        xblock = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)
        xblock.reusable_configuration_id = ''
        placement = LtiConfiguration.objects.create(
            location=xblock.scope_ids.usage_id,
            version=LtiConfiguration.LTI_1P3,
            config_store=LtiConfiguration.CONFIG_ON_DB,
        )
        before = ReusableLtiConfiguration.objects.count()

        with self.assertRaises(UnboundSelection):
            resolve(xblock)

        placement.refresh_from_db()
        self.assertIsNone(placement.reusable_configuration_id)
        self.assertEqual(ReusableLtiConfiguration.objects.count(), before)
        self.assertFalse(Lti1p3Passport.objects.exists())

    def test_unassigned_version_denies_runtime_and_is_never_repaired(self):
        """
        A NULL stored version denies identity and the consumer, and stays NULL.

        A converted row keeps its unassigned version: resolution never borrows the
        placement's version and never writes one back.
        """
        configuration = make_reusable_configuration(version=None, lti_1p3_launch_url=LAUNCH_URL)
        xblock = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)
        xblock.reusable_configuration_id = str(configuration.passport_id)
        placement = LtiConfiguration.objects.create(
            location=xblock.scope_ids.usage_id,
            version=LtiConfiguration.LTI_1P3,
            config_store=LtiConfiguration.CONFIG_ON_DB,
            reusable_configuration=configuration,
        )

        self.assertEqual(placement.reusable_configuration_id, configuration.pk)
        with patch.object(ReusableLtiConfiguration, 'save') as save_mock:
            with self.assertRaises(UnsupportedVersion):
                resolve(xblock)
            save_mock.assert_not_called()

        configuration.refresh_from_db()
        self.assertIsNone(configuration.version)
        placement.refresh_from_db()
        self.assertEqual(placement.version, LtiConfiguration.LTI_1P3)

    def test_deployment_id_uses_the_stored_value_or_the_historical_one(self):
        """
        A copied registration keeps the historical "1" until a deployment ID is stored.
        """
        placement = LtiConfiguration.objects.create(
            location='block-v1:course+test+2020+type@problem+block@deployment',
            version=LtiConfiguration.LTI_1P3,
            config_store=LtiConfiguration.CONFIG_ON_DB,
            reusable_configuration=self.reusable_configuration_db,
        )

        self.reusable_configuration_db.lti_1p3_deployment_id = ''
        self.reusable_configuration_db.save()
        placement = LtiConfiguration.objects.get(pk=placement.pk)
        self.assertEqual(
            placement.get_lti_consumer(resolved_placement(self.reusable_configuration_db)).deployment_id,
            "1",
        )

        self.reusable_configuration_db.lti_1p3_deployment_id = 'deployment-7'
        self.reusable_configuration_db.save()
        placement = LtiConfiguration.objects.get(pk=placement.pk)
        self.assertEqual(
            placement.get_lti_consumer(resolved_placement(self.reusable_configuration_db)).deployment_id,
            'deployment-7',
        )

    def test_effective_version_reads_the_reusable_configuration(self):
        """
        A placement bound to a registration of another version builds that version's consumer.

        The removed get_effective_version read a stored version of record. The
        registration's version now governs and the placement's stored version is neither
        compared nor changed.
        """
        self.reusable_configuration_db.version = LtiConfiguration.LTI_1P1
        self.reusable_configuration_db.lti_1p1_launch_url = LAUNCH_URL
        self.reusable_configuration_db.lti_1p1_client_key = 'registration-key'
        self.reusable_configuration_db.lti_1p1_client_secret = 'registration-secret'
        self.reusable_configuration_db.save()
        LtiConfiguration.objects.filter(pk=self.lti_1p3_config_db.pk).update(version=LtiConfiguration.LTI_1P1)

        placement = LtiConfiguration.objects.get(pk=self.lti_1p3_config_db.pk)

        with patch.object(LtiConfiguration, 'save') as save_mock:
            consumer = placement.get_lti_consumer(
                resolved_placement(self.reusable_configuration_db),
            )
            save_mock.assert_not_called()

        self.assertIsInstance(consumer, LtiConsumer1p1)
        self.assertEqual(consumer.oauth_key, 'registration-key')
        self.assertEqual(consumer.lti_launch_url, LAUNCH_URL)
        placement.refresh_from_db()
        self.assertEqual(placement.version, LtiConfiguration.LTI_1P1)

    @ddt.data(
        (LtiConfiguration.LTI_1P1, LtiConfiguration.LTI_1P3),
        (LtiConfiguration.LTI_1P3, LtiConfiguration.LTI_1P1),
    )
    @ddt.unpack
    def test_version_mismatch_refuses_a_consumer_without_changing_versions(
        self, placement_version, configuration_version,
    ):
        """
        The registration's version builds the consumer without changing either stored version.

        The removed mismatch refusal is intentionally gone: the resolved version alone
        decides the protocol, and both rows keep exactly what they stored.
        """
        if configuration_version == LtiConfiguration.LTI_1P1:
            configuration = make_reusable_configuration(
                version=LtiConfiguration.LTI_1P1,
                generate_keys=False,
                lti_1p1_launch_url=LAUNCH_URL,
                lti_1p1_client_key='registration-key',
                lti_1p1_client_secret='registration-secret',
            )
        else:
            configuration = make_reusable_configuration(lti_1p3_launch_url=LAUNCH_URL)
        placement = LtiConfiguration.objects.create(
            location=f'block-v1:course+test+2020+type@problem+block@mismatch-{placement_version}',
            version=placement_version,
            config_store=LtiConfiguration.CONFIG_ON_DB,
            reusable_configuration=configuration,
        )

        with patch.object(LtiConfiguration, 'save') as save_mock, \
                patch.object(ReusableLtiConfiguration, 'save') as catalog_save_mock:
            consumer = placement.get_lti_consumer(
                resolved_placement(configuration, version=configuration_version),
            )
            save_mock.assert_not_called()
            catalog_save_mock.assert_not_called()

        if configuration_version == LtiConfiguration.LTI_1P1:
            self.assertIsInstance(consumer, LtiConsumer1p1)
        else:
            self.assertEqual(consumer.client_id, configuration.lti_1p3_client_id)

        placement.refresh_from_db()
        configuration.refresh_from_db()
        self.assertEqual(placement.version, placement_version)
        self.assertEqual(configuration.version, configuration_version)

    def test_inactive_configuration_still_builds_a_consumer(self):
        """
        Inactive gates launches and new tokens, not keyset reads or service authentication.
        """
        self.reusable_configuration_db.is_active = False
        self.reusable_configuration_db.save()

        consumer = LtiConfiguration.objects.get(pk=self.lti_1p3_config_db.pk).get_lti_consumer(
            resolved_placement(self.reusable_configuration_db),
        )

        self.assertEqual(consumer.client_id, 'database-client-id')

    def test_consumer_uses_reusable_identity_and_stored_deployment_id(self):
        """
        The constructed consumer carries the reusable identity, keys and deployment ID.
        """
        configuration = make_reusable_configuration(
            lti_1p3_client_id='reusable-client-id',
            lti_1p3_deployment_id='deployment-7',
            lti_1p3_tool_public_key=self.public_key.decode(),
        )
        placement = LtiConfiguration.objects.create(
            version=LtiConfiguration.LTI_1P3,
            config_store=LtiConfiguration.CONFIG_ON_DB,
            location='block-v1:course+test+2020+type@problem+block@consumer-identity',
            lti_1p3_launch_url=LAUNCH_URL,
            lti_1p3_oidc_url='http://tool.example/oidc',
            reusable_configuration=configuration,
        )

        consumer = placement.get_lti_consumer(resolved_placement(configuration))

        self.assertEqual(consumer.client_id, 'reusable-client-id')
        self.assertEqual(consumer.deployment_id, 'deployment-7')
        self.assertIsNotNone(consumer.key_handler.key)

    @patch.object(LtiConfiguration, 'sync_configurations')
    def test_save(self, sync_configurations_mock):
        """Test save method."""
        self.assertEqual(self.lti_1p3_config.save(), None)
        sync_configurations_mock.assert_called_once_with()

    @patch('lti_consumer.models.isinstance', return_value=True)
    @patch.object(LtiConfiguration.objects, 'filter')
    @patch('lti_consumer.models.model_to_dict')
    @patch('lti_consumer.models.setattr')
    def test_sync_configurations_with_ccx_location(
        self,
        setattr_mock,
        model_to_dict_mock,
        filter_mock,
        isinstance_mock,
    ):
        """
        Test sync_configurations method with CCX location.
        """
        model_to_dict_mock.return_value = {'test': 'test'}
        self.lti_1p3_config.location = 'ccx-block-v1:course+test+2020+ccx@1+type@problem+block@test'

        self.assertEqual(self.lti_1p3_config.sync_configurations(), None)
        isinstance_mock.assert_called_once_with(self.lti_1p3_config.location, CCXBlockUsageLocator)
        filter_mock.assert_has_calls([
            call(location=self.lti_1p3_config.location.to_block_locator()),
            call().first(),
        ])
        model_to_dict_mock.assert_called_once_with(
            filter_mock.return_value.first(),
            ['id', 'config_id', 'location', 'external_config'],
        )
        setattr_mock.assert_called_once_with(self.lti_1p3_config, 'test', 'test')

    @patch('lti_consumer.models.isinstance', return_value=False)
    @patch.object(LtiConfiguration.objects, 'filter')
    @patch('lti_consumer.models.model_to_dict')
    def test_sync_configurations_with_location(
        self,
        model_to_dict_mock,
        filter_mock,
        isinstance_mock,
    ):
        """
        Test sync_configurations method with location.
        """
        self.assertEqual(self.lti_1p3_config.sync_configurations(), None)
        isinstance_mock.assert_called_once_with(self.lti_1p3_config.location, CCXBlockUsageLocator)
        filter_mock.assert_has_calls([
            call(location__endswith=str(self.lti_1p3_config.location).split('@')[-1]),
            call().filter(location__startswith=CCXBlockUsageLocator.CANONICAL_NAMESPACE),
            call().filter().exclude(id=self.lti_1p3_config.pk),
            call().filter().exclude().update(**model_to_dict_mock),
        ])
        model_to_dict_mock.assert_called_once_with(
            self.lti_1p3_config,
            ['id', 'config_id', 'location', 'external_config'],
        )

    @patch('lti_consumer.models.isinstance', return_value=False)
    @patch.object(LtiConfiguration.objects, 'filter', side_effect=IndexError())
    @patch('lti_consumer.models.log.exception')
    def test_sync_configurations_with_invalid_location(
        self,
        log_exception_mock,
        filter_mock,
        isinstance_mock,
    ):
        """
        Test sync_configurations method with invalid location.
        """
        self.assertEqual(self.lti_1p3_config.sync_configurations(), None)
        isinstance_mock.assert_called_once_with(self.lti_1p3_config.location, CCXBlockUsageLocator)
        filter_mock.assert_called_once_with(location__endswith=str(self.lti_1p3_config.location).split('@')[-1])
        log_exception_mock.assert_called_once_with(
            f'Failed to query children CCX LTI configurations: '
            f'Failed to parse main LTI configuration location: {self.lti_1p3_config.location}'
        )

    @patch('lti_consumer.models.get_external_config_from_filter')
    @patch('lti_consumer.models.external_multiple_launch_urls_enabled')
    def test_external_lti_consumer_1p3_returns_launch_url_from_block(
        self,
        external_multiple_launch_urls_enabled,
        filter_mock
    ):
        """
        Verify that the external LTI consumer uses the block's launch URL when multiple launch URLs are enabled.

        When the `external_multiple_launch_urls_enabled` flag is True, the consumer's
        `launch_url` should be set to the `lti_1p3_launch_ur`l` from the loaded block rather than
        the default URL provided by the external configuration.
        """
        external_multiple_launch_urls_enabled.return_value = True
        filter_mock.return_value = {
            'lti_1p3_launch_url': 'http://launch-url-from-config.example/launch',
        }
        consumer = self.lti_1p3_config_external.get_lti_consumer(self.resolved_external())
        self.assertEqual(consumer.launch_url, self.xblock.lti_1p3_launch_url)

    @patch('lti_consumer.models.get_external_config_from_filter')
    @patch('lti_consumer.models.external_multiple_launch_urls_enabled')
    def test_external_launch_url_override_keeps_provider_redirect_uris(
        self,
        external_multiple_launch_urls_enabled,
        filter_mock
    ):
        """
        Verify the block launch URL override does not change the default redirect URIs.

        Redirect URIs default to the provider launch and deep-linking URLs, even when the
        multiple launch URLs feature replaces the launch URL used to reach the tool.
        """
        external_multiple_launch_urls_enabled.return_value = True
        filter_mock.return_value = {
            'lti_1p3_launch_url': 'http://launch-url-from-config.example/launch',
            'lti_advantage_deep_linking_launch_url': 'http://launch-url-from-config.example/dl',
        }

        consumer = self.lti_1p3_config_external.get_lti_consumer(self.resolved_external())

        self.assertEqual(consumer.launch_url, self.xblock.lti_1p3_launch_url)
        self.assertEqual(
            consumer.redirect_uris,
            [
                'http://launch-url-from-config.example/launch',
                'http://launch-url-from-config.example/dl',
            ],
        )


class TestLtiAgsLineItemModel(TestBaseWithPatch):
    """
    Unit tests for LtiAgsLineItem model methods.
    """
    def setUp(self):
        super().setUp()

        self.dummy_location = 'block-v1:course+test+2020+type@problem+block@test'
        self.lti_ags_model = LtiAgsLineItem.objects.create(
            resource_id="test-id",
            label="this-is-a-test",
            resource_link_id=self.dummy_location,
            score_maximum=100,
        )

    def test_repr(self):
        """
        Test String representation of model.
        """
        self.assertEqual(
            str(self.lti_ags_model),
            "block-v1:course+test+2020+type@problem+block@test - this-is-a-test"
        )


class TestLtiAgsScoreModel(TestBaseWithPatch):
    """
    Unit tests for LtiAgsScore model methods.
    """

    def setUp(self):
        super().setUp()

        # patch things related to LtiAgsScore post_save signal receiver
        compat_mock = patch("lti_consumer.signals.signals.compat")
        self.addCleanup(compat_mock.stop)
        self._compat_mock = compat_mock.start()
        self._compat_mock.load_block_as_user.return_value = make_xblock(
            'lti_consumer', LtiConsumerXBlock, {
                'due': datetime.now(timezone.utc),
                'graceperiod': timedelta(days=2),
            }
        )

        self.dummy_location = 'block-v1:course+test+2020+type@problem+block@test'

        self.lti_config = LtiConfiguration.objects.create(
            config_id='6c440bf4-face-beef-face-e8bcfb1e53bd',
            location=self.dummy_location,
            version=LtiConfiguration.LTI_1P3,
            config_store=LtiConfiguration.CONFIG_ON_XBLOCK,
        )

        self.line_item = LtiAgsLineItem.objects.create(
            lti_configuration=self.lti_config,
            resource_id="test-id",
            label="this-is-a-test",
            resource_link_id=self.dummy_location,
            score_maximum=100,
        )
        self.score = LtiAgsScore.objects.create(
            line_item=self.line_item,
            timestamp='2020-10-04T18:54:46.736+00:00',
            score_given=10,
            score_maximum=100,
            comment='Better luck next time',
            grading_progress=LtiAgsScore.FULLY_GRADED,
            activity_progress=LtiAgsScore.COMPLETED,
            user_id='test-user'
        )

    def test_no_score_max_fails_when_setting_score(self):
        """
        Test if the model raises an exception when trying to set a `scoreGiven` without `scoreMaximum`.
        """
        with self.assertRaises(ValidationError):
            self.score.score_given = 10
            self.score.score_maximum = None
            self.score.save()

    def test_no_score_max_fails_when_setting_zero_score(self):
        """
        Test that a `scoreGiven` of 0 without `scoreMaximum` is rejected too, not just a
        truthy `scoreGiven`.
        """
        with self.assertRaises(ValidationError):
            self.score.score_given = 0
            self.score.score_maximum = None
            self.score.save()

    def test_score_max_fails_when_zero_with_score_given_set(self):
        """
        Test that `scoreMaximum=0` with a set `scoreGiven` is rejected, not just
        `scoreMaximum=None`. Zero is not a usable denominator.
        """
        with self.assertRaises(ValidationError):
            self.score.score_given = 10
            self.score.score_maximum = 0
            self.score.save()

    def test_repr(self):
        """
        Test String representation of model.
        """
        self.assertEqual(
            str(self.score),
            f"LineItem {self.line_item.id}: score 10.0 out of 100.0 - FullyGraded"
        )


class TestLtiDlContentItemModel(TestBaseWithPatch):
    """
    Unit tests for LtiDlContentItem model methods.
    """
    def setUp(self):
        super().setUp()

        self.xblock_attributes = {'lti_version': 'lti_1p3'}
        self.xblock = make_xblock('lti_consumer', LtiConsumerXBlock, self.xblock_attributes)

        self.lti_1p3_config = LtiConfiguration.objects.create(
            location=self.xblock.scope_ids.usage_id,
            version=LtiConfiguration.LTI_1P3
        )

    def test_repr(self):
        """
        Test String representation of model.
        """

        content_item = LtiDlContentItem.objects.create(
            lti_configuration=self.lti_1p3_config,
            content_type=LtiDlContentItem.IMAGE,
            attributes={}
        )
        self.assertEqual(
            str(content_item),
            "[CONFIG_ON_XBLOCK] lti_1p3 - "
            f"{content_item.lti_configuration.location}: image"
        )


@contextmanager
def lti_consumer_fields_editing_flag(course_id, enabled_for_course=False):
    """
    Yields CourseEditLTIFieldsEnabledFlag record for unit tests

    Arguments:
        course_id (CourseLocator): course locator to control this feature for.
        enabled_for_course (bool): whether feature is enabled for 'course_id'
    """
    RequestCache.clear_all_namespaces()
    CourseAllowPIISharingInLTIFlag.objects.create(course_id=course_id, enabled=enabled_for_course)
    yield


@ddt.ddt
class TestLTIConsumerHideFieldsFlag(TestBaseWithPatch):
    """
    Tests the behavior of the flags for lti consumer fields' editing feature.
    These are set via Django admin settings.
    """

    def setUp(self):
        super().setUp()
        self.course_id = CourseLocator(org="edx", course="course", run="run")

    @ddt.data(
        (True, True),
        (True, False),
        (False, True),
        (False, False),
    )
    @ddt.unpack
    def test_lti_fields_editing_feature_flags(self, enabled_for_course, is_already_sharing_learner_info):
        """
        Test that feature flag works correctly with course-specific configuration in combination with
        a boolean which indicates whether a course-run already sharing learner username/email - given
        the course-specific configuration record is present.
        """
        with lti_consumer_fields_editing_flag(
            course_id=self.course_id,
            enabled_for_course=enabled_for_course
        ):
            feature_enabled = CourseAllowPIISharingInLTIFlag.lti_access_to_learners_editable(
                self.course_id,
                is_already_sharing_learner_info,
            )
            self.assertEqual(feature_enabled, enabled_for_course)

    @ddt.data(True, False)
    def test_lti_fields_editing_is_backwards_compatible(self, is_already_sharing_learner_info):
        """
        Test that feature flag works correctly with a boolean which indicates whether a course-run already
        sharing learner username/email - given the course-specific configuration record is not set previously.

        This tests the backward compatibility which currently is: if an existing course run is already
        sharing learner information then this feature should be enabled for that course run by default.
        """
        feature_enabled = CourseAllowPIISharingInLTIFlag.lti_access_to_learners_editable(
            self.course_id,
            is_already_sharing_learner_info,
        )
        feature_flag_created = CourseAllowPIISharingInLTIFlag.objects.filter(course_id=self.course_id).exists()
        self.assertEqual(feature_flag_created, is_already_sharing_learner_info)
        self.assertEqual(feature_enabled, is_already_sharing_learner_info)

    def test_enable_disable_course_flag(self):
        """
        Ensures that the flag, once enabled for a course, can also be disabled.
        """
        with lti_consumer_fields_editing_flag(
            course_id=self.course_id,
            enabled_for_course=True
        ):
            self.assertTrue(CourseAllowPIISharingInLTIFlag.lti_access_to_learners_editable(self.course_id, False))

        with lti_consumer_fields_editing_flag(
            course_id=self.course_id,
            enabled_for_course=False
        ):
            self.assertFalse(CourseAllowPIISharingInLTIFlag.lti_access_to_learners_editable(self.course_id, False))


class ReusableConfigurationModelTests(TestCase):
    """Signing-key generation and tool-key validation."""

    def make_configuration(self, **kwargs):
        values = {'name': 'Model test', 'version': ReusableLtiConfiguration.LTI_1P3}
        values.update(kwargs)
        return ReusableLtiConfiguration.objects.create(**values)

    def test_generate_lti_1p3_keys_if_missing_lifecycle(self):
        """One key pair, generated once, reused on re-read and rebuilt if only the JWK is lost."""
        configuration = self.make_configuration()
        self.assertFalse(configuration.lti_1p3_internal_private_key)
        self.assertFalse(configuration.lti_1p3_internal_private_key_id)
        self.assertFalse(configuration.lti_1p3_internal_public_jwk)

        # Phase 1: the first call generates and stores one valid key pair. Sequential on
        # purpose: later phases compare against these values, so a failure here must stop.
        configuration.generate_lti_1p3_keys_if_missing()
        configuration.refresh_from_db()
        self.assertTrue(configuration.lti_1p3_internal_private_key)
        self.assertTrue(configuration.lti_1p3_internal_private_key_id)
        key_set = json.loads(configuration.lti_1p3_internal_public_jwk)['keys']
        self.assertEqual(key_set[0]['kid'], configuration.lti_1p3_internal_private_key_id)
        stored_private_key = configuration.lti_1p3_internal_private_key
        stored_private_key_id = configuration.lti_1p3_internal_private_key_id
        stored_jwk = configuration.lti_1p3_internal_public_jwk

        # Phase 2: a second call keeps the exact stored tuple.
        configuration.generate_lti_1p3_keys_if_missing()
        configuration.refresh_from_db()
        self.assertEqual(
            (
                configuration.lti_1p3_internal_private_key,
                configuration.lti_1p3_internal_private_key_id,
                configuration.lti_1p3_internal_public_jwk,
            ),
            (stored_private_key, stored_private_key_id, stored_jwk),
        )

        # Phase 3: a blank JWK is rebuilt from the stored private key.
        configuration.lti_1p3_internal_public_jwk = ''
        configuration.save()
        configuration.generate_lti_1p3_keys_if_missing()
        configuration.refresh_from_db()
        self.assertEqual(json.loads(configuration.lti_1p3_internal_public_jwk), json.loads(stored_jwk))
        self.assertEqual(configuration.lti_1p3_internal_private_key, stored_private_key)
        self.assertEqual(configuration.lti_1p3_internal_private_key_id, stored_private_key_id)

    def test_clean_validates_tool_key_mode_and_key_material(self):
        """Each mode still enforces its own message, and every legitimate key setting is accepted."""
        with self.subTest('public-key mode without a key is rejected'):
            with self.assertRaisesMessage(ValidationError, 'A public key is required in public-key mode.'):
                self.make_configuration(lti_1p3_tool_key_mode='public_key').clean()

        with self.subTest('keyset-URL mode without a URL is rejected'):
            with self.assertRaisesMessage(ValidationError, 'A keyset URL is required in keyset-URL mode.'):
                self.make_configuration(lti_1p3_tool_key_mode='keyset_url').clean()

        with self.subTest('absent tool key settings are accepted'):
            self.make_configuration().clean()

        with self.subTest('public-key mode with a key is accepted'):
            self.make_configuration(
                lti_1p3_tool_key_mode='public_key',
                lti_1p3_tool_public_key='-----BEGIN PUBLIC KEY-----',
            ).clean()

        with self.subTest('keyset-URL mode with a URL is accepted'):
            self.make_configuration(
                lti_1p3_tool_key_mode='keyset_url',
                lti_1p3_tool_keyset_url='https://tool.example/jwks',
            ).clean()

        with self.subTest('key material without a mode is accepted'):
            for label, key_material in (
                ('public key', {'lti_1p3_tool_public_key': '-----BEGIN PUBLIC KEY-----'}),
                ('keyset URL', {'lti_1p3_tool_keyset_url': 'https://tool.example/jwks'}),
            ):
                with self.subTest(label):
                    self.make_configuration(lti_1p3_tool_key_mode=None, **key_material).clean()

"""
J9, J11, J12 and J35: one read-only resolver over the caller's block branch.

The resolver is driven through its public functions against saved registrations and
blocks built from real XBlock fields; only the modulestore branch boundary is stubbed.
The Appendix A allowlist has its own parity class, which parses the recorded decision
document row for row.
"""

import sys
import types
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

import ddt
from django.db import connection
from django.test import SimpleTestCase, TestCase
from django.test.utils import CaptureQueriesContext
from opaque_keys.edx.keys import CourseKey
from opaque_keys.edx.locator import CourseLocator, LibraryLocator
from xblock.runtime import DictKeyValueStore, KvsFieldData
from workbench.runtime import WorkbenchRuntime

from lti_consumer.exceptions import (
    MissingPublishedBlock,
    MissingServiceRow,
    PlacementResolutionError,
    ResolutionReason,
    UnboundSelection,
    UnresolvedRegistration,
    UnsupportedVersion,
)
from lti_consumer.lti_xblock import LtiConsumerXBlock
from lti_consumer.models import Lti1p3Passport, LtiConfiguration, ReusableLtiConfiguration
from lti_consumer.plugin.compat import load_published_xblock
from lti_consumer.resolver import (
    PLACEMENT_OVERRIDE_ALLOWLIST,
    BindingState,
    BindingStatus,
    binding_status,
    resolve,
    resolve_published,
    resolve_published_binding,
)
from lti_consumer.tests.test_utils import generate_scope_ids, make_reusable_configuration

COURSE_KEY = 'course-v1:Org+Course+Run'
OTHER_COURSE_KEY = 'course-v1:Other+Course+Run'
OTHER_RUN_KEY = 'course-v1:Org+Course+OtherRun'
ALLOWLIST_DOCUMENT = (
    Path(__file__).parents[4] / 'docs' / 'decisions' / '0009-reusable-configuration-placement-allowlist.rst'
)


def allowlist_rows():
    """Return the Appendix A table of the recorded decision as a list of cell lists."""
    rows: list[list[str]] = []
    cells: list[str] = []
    for line in ALLOWLIST_DOCUMENT.read_text(encoding='utf-8').splitlines():
        if line.startswith('   * - '):
            if cells:
                rows.append(cells)
            cells = [line[7:].strip()]
        elif cells and line.startswith('     '):
            cell = line[5:]
            if cell.startswith('- '):
                cells.append(cell[2:].strip())
            elif cell.strip() in ('', '-'):
                cells.append('')
            else:
                # A wrapped cell continues the cell above it.
                cells[-1] = f'{cells[-1]} {cell.strip()}'.strip()
        elif line.strip():
            if cells:
                rows.append(cells)
            cells = []
    if cells:
        rows.append(cells)
    return rows


def make_block(course_key=COURSE_KEY, **attributes):
    """Build one block on a chosen destination, backed by real XBlock field storage."""
    if not isinstance(course_key, CourseKey):
        course_key = CourseKey.from_string(course_key)
    runtime = WorkbenchRuntime()
    field_data = KvsFieldData(DictKeyValueStore())
    scope_ids = generate_scope_ids(course_key, 'lti_consumer')
    block = LtiConsumerXBlock(runtime, field_data, scope_ids=scope_ids)
    block.runtime = SimpleNamespace(hostname='localhost')
    for name, value in attributes.items():
        setattr(block, name, value)
    return block


def registration_1p3(context_type='site', context_key='', **defaults):
    """Create one complete saved LTI 1.3 registration, keys included."""
    values = {'lti_1p3_launch_url': 'https://tool.example/launch'}
    values.update(defaults)
    return make_reusable_configuration(context_type=context_type, context_key=context_key, **values)


def registration_1p1(context_type='site', context_key='', **defaults):
    """Create one complete saved LTI 1.1 registration with its own credentials."""
    values = {
        'lti_1p1_launch_url': 'https://tool.example/1p1-launch',
        'lti_1p1_client_key': 'registration-key',
        'lti_1p1_client_secret': 'registration-secret',
    }
    values.update(defaults)
    return make_reusable_configuration(
        version=ReusableLtiConfiguration.LTI_1P1,
        generate_keys=False,
        context_type=context_type,
        context_key=context_key,
        **values,
    )


class AppendixAAllowlistParityTests(SimpleTestCase):
    """The resolver's allowlist is the recorded Appendix A table, row for row."""

    def test_every_overrideable_row_is_allowlisted_in_document_order(self):
        overrideable = [row[0] for row in allowlist_rows() if len(row) > 1 and row[1] == 'Yes']
        self.assertEqual(len(overrideable), 14, 'the recorded table marks fourteen rows as overrideable')
        self.assertEqual(
            [entry.adr_row for entry in PLACEMENT_OVERRIDE_ALLOWLIST.values()],
            overrideable,
            'the constant must mirror the document, in order, with no extra or missing row',
        )

    def test_both_launch_url_rows_are_allowlisted_on_their_own_fields(self):
        connection_rows = {
            entry.adr_row: entry for entry in PLACEMENT_OVERRIDE_ALLOWLIST.values()
            if entry.adr_row.startswith('Launch URL')
        }
        self.assertEqual(
            list(connection_rows),
            ['Launch URL (currently LTI 1.1 URL)', 'Launch URL'],
            'both Launch URL rows are allowlisted, and they are distinct rows',
        )
        lti_1p1_row = connection_rows['Launch URL (currently LTI 1.1 URL)']
        lti_1p3_row = connection_rows['Launch URL']
        self.assertEqual(
            ('launch_url', 'lti_1p1_launch_url'),
            (lti_1p1_row.block_field, lti_1p1_row.configuration_field),
        )
        self.assertEqual(
            ('lti_1p3_launch_url', 'lti_1p3_launch_url'),
            (lti_1p3_row.block_field, lti_1p3_row.configuration_field),
        )

    def test_every_row_names_its_block_field_key_and_a_real_registration_field(self):
        for block_field, entry in PLACEMENT_OVERRIDE_ALLOWLIST.items():
            with self.subTest(row=entry.adr_row):
                self.assertEqual(entry.block_field, block_field)
                self.assertIn(entry.block_field, LtiConsumerXBlock.fields)
                self.assertIsNotNone(ReusableLtiConfiguration._meta.get_field(entry.configuration_field))

    def test_connection_identity_and_service_settings_are_not_allowlisted(self):
        configuration_only = (
            'lti_1p1_client_key',
            'lti_1p1_client_secret',
            'lti_1p3_oidc_url',
            'lti_1p3_redirect_uris',
            'lti_1p3_client_id',
            'lti_1p3_deployment_id',
            'lti_1p3_tool_public_key',
            'lti_1p3_tool_keyset_url',
            'lti_advantage_deep_linking_launch_url',
            'lti_advantage_ags_mode',
            'lti_advantage_enable_nrps',
            'ask_to_send_username',
            'ask_to_send_email',
            'description',
        )
        for field_name in configuration_only:
            with self.subTest(field=field_name):
                self.assertNotIn(field_name, PLACEMENT_OVERRIDE_ALLOWLIST)


class ResolutionTaxonomyTests(TestCase):
    """The error reasons and binding statuses are the public vocabulary of the module."""

    def test_placement_resolution_error_reasons_are_stable(self):
        self.assertEqual(
            {reason.value for reason in ResolutionReason},
            {
                'unbound',
                'malformed',
                'nonexistent',
                'inactive',
                'incomplete',
                'ineligible',
                'unsupported_version',
                'missing_published_block',
                'missing_service_row',
            },
        )

    def test_unresolved_registration_accepts_only_registration_reasons(self):
        for reason in (ResolutionReason.MALFORMED, ResolutionReason.NONEXISTENT, ResolutionReason.INACTIVE,
                       ResolutionReason.INCOMPLETE, ResolutionReason.INELIGIBLE):
            with self.subTest(reason=reason):
                self.assertIs(UnresolvedRegistration(reason).reason, reason)
        for reason in (ResolutionReason.UNBOUND, ResolutionReason.UNSUPPORTED_VERSION,
                       ResolutionReason.MISSING_SERVICE_ROW):
            with self.subTest(reason=reason):
                self.assertRaises(ValueError, UnresolvedRegistration, reason)

    def test_binding_states_are_the_declared_four(self):
        self.assertEqual(
            {state.value for state in BindingState},
            {'ok', 'unbound', 'stale', 'ineligible'},
        )

    def test_binding_status_is_a_value_of_state_and_reason(self):
        bound = BindingStatus(BindingState.OK, None)
        stale = BindingStatus(BindingState.STALE, ResolutionReason.INACTIVE)
        self.assertIs(bound.status, BindingState.OK)
        self.assertIsNone(bound.reason)
        self.assertIs(stale.status, BindingState.STALE)
        self.assertIs(stale.reason, ResolutionReason.INACTIVE)
        with self.assertRaises(AttributeError):
            bound.status = BindingState.UNBOUND

    def test_reserved_and_typed_errors_keep_their_own_reason(self):
        self.assertIs(UnboundSelection().reason, ResolutionReason.UNBOUND)
        self.assertIs(UnsupportedVersion('unsupported').reason, ResolutionReason.UNSUPPORTED_VERSION)
        self.assertIs(MissingServiceRow('missing row').reason, ResolutionReason.MISSING_SERVICE_ROW)
        self.assertIsInstance(MissingServiceRow('missing row'), PlacementResolutionError)

    def test_error_text_carries_no_stored_material(self):
        registration = registration_1p1(lti_1p1_client_key='', lti_1p1_client_secret='registration-secret')
        block = make_block(reusable_configuration_id=str(registration.passport_id))
        with self.assertRaises(UnresolvedRegistration) as raised:
            resolve(block)
        self.assertIs(raised.exception.reason, ResolutionReason.INCOMPLETE)
        self.assertNotIn('registration-secret', str(raised.exception))


@ddt.ddt
class ResolvePlacementTests(TestCase):
    """Resolution reads one saved registration and the caller's authored overrides."""

    def test_j35_reusable_lti_1p1_placement_takes_version_and_identity_from_its_registration(self):
        """J35: a reusable 1.1 placement's version, launch URL and key/secret are the registration's.

        The block's own version, its legacy passport field, the retained passport row and
        the derived foreign key are all present and all wrong: none of them is consulted.
        The registration supplies the allowlisted presentation and grading defaults, and
        the block's compatibility scalars are left exactly as authored: placement content
        arrives from the caller's branch through placement_overrides.
        """
        registration = registration_1p1(
            context_type='course',
            context_key=COURSE_KEY,
            display_name='Registration display name',
            enable_grading=True,
            grade_weight=5.0,
        )
        other_registration = registration_1p3(name='another registration')
        passport = Lti1p3Passport.objects.create(name='legacy passport', lti_1p3_client_id='passport-client-id')
        block = make_block(
            lti_version='lti_1p3',
            launch_url='https://block.example/stale-launch',
            lti_id='legacy-passport-id',
            lti_1p3_passport_id=str(uuid.uuid4()),
            reusable_configuration_id=str(registration.passport_id),
        )
        LtiConfiguration.objects.create(
            location=block.scope_ids.usage_id,
            version=LtiConfiguration.LTI_1P3,
            config_store=LtiConfiguration.CONFIG_ON_DB,
            reusable_configuration=other_registration,
            lti_1p3_passport=passport,
        )

        resolved = resolve(block)

        self.assertEqual(resolved.version, ReusableLtiConfiguration.LTI_1P1)
        self.assertEqual(resolved.settings['launch_url'], 'https://tool.example/1p1-launch')
        self.assertEqual(resolved.configuration.lti_1p1_client_key, 'registration-key')
        self.assertEqual(resolved.configuration.lti_1p1_client_secret, 'registration-secret')
        self.assertEqual(resolved.settings['display_name'], 'Registration display name')
        self.assertEqual(resolved.settings['has_score'], True)
        self.assertEqual(resolved.settings['weight'], 5.0)
        self.assertEqual(block.display_name, 'LTI Consumer', 'the resolver writes nothing to the block')
        self.assertEqual(block.lti_version, 'lti_1p3')

    def test_j35_presentation_and_grading_overrides_come_from_the_caller_branch(self):
        """J35: presentation and grading content is authored on the caller's branch only."""
        registration = registration_1p1(display_name='Registration display name', enable_grading=False)
        published_block = make_block(reusable_configuration_id=str(registration.passport_id))
        draft_block = make_block(
            reusable_configuration_id=str(registration.passport_id),
            placement_overrides={'display_name': 'Draft display name', 'has_score': True},
        )

        self.assertEqual(resolve(published_block).settings['display_name'], 'Registration display name')
        self.assertEqual(resolve(published_block).settings['has_score'], False)
        self.assertEqual(resolve(draft_block).settings['display_name'], 'Draft display name')
        self.assertEqual(resolve(draft_block).settings['has_score'], True)
        self.assertEqual(published_block.placement_overrides, {}, 'published content is not written')

    def test_j11_two_placements_share_live_registration_defaults(self):
        """J11: one registration, two placements; a default change is observed on the next read."""
        registration = registration_1p3(display_name='Shared default name', inline_height=800)
        inheriting = make_block(reusable_configuration_id=str(registration.passport_id))
        overriding = make_block(
            reusable_configuration_id=str(registration.passport_id),
            placement_overrides={'display_name': 'This placement'},
        )

        self.assertEqual(resolve(inheriting).settings['display_name'], 'Shared default name')
        self.assertEqual(resolve(overriding).settings['display_name'], 'This placement')

        registration.display_name = 'Changed default name'
        registration.inline_height = 640
        registration.save()

        self.assertEqual(resolve(inheriting).settings['display_name'], 'Changed default name')
        self.assertEqual(resolve(inheriting).settings['inline_height'], 640)
        self.assertEqual(resolve(overriding).settings['display_name'], 'This placement')
        self.assertEqual(resolve(overriding).settings['inline_height'], 640)

    @ddt.data(
        ('button_text', '', 'Default button text'),
        ('has_score', False, True),
        ('weight', 0, 1.0),
        ('custom_parameters', [], ['page=1']),
    )
    @ddt.unpack
    def test_j12_present_falsy_override_is_never_inheritance(self, field_name, override, default):
        """J12: a present falsy key overrides; only key absence inherits the shared default."""
        registration = registration_1p3(
            launch_button_text='Default button text',
            enable_grading=True,
            grade_weight=1.0,
            custom_parameters=['page=1'],
        )
        overriding = make_block(
            reusable_configuration_id=str(registration.passport_id),
            placement_overrides={field_name: override},
        )
        inheriting = make_block(reusable_configuration_id=str(registration.passport_id))

        self.assertEqual(resolve(overriding).settings[field_name], override)
        self.assertEqual(resolve(inheriting).settings[field_name], default)
        self.assertNotIn(field_name, inheriting.placement_overrides)

        overriding.placement_overrides.pop(field_name)
        self.assertEqual(resolve(overriding).settings[field_name], default, 'clearing returns to the default')

    def test_non_allowlisted_override_is_not_settings_authority(self):
        """Only allowlisted keys are read; connection and identity values stay the registration's."""
        registration = registration_1p3(lti_1p3_oidc_url='https://tool.example/oidc')
        block = make_block(
            reusable_configuration_id=str(registration.passport_id),
            placement_overrides={
                'lti_1p3_oidc_url': 'https://attacker.example/oidc',
                'lti_1p3_client_id': 'attacker-client-id',
                'lti_1p1_client_secret': 'attacker-secret',
            },
        )

        resolved = resolve(block)

        self.assertNotIn('lti_1p3_oidc_url', resolved.settings)
        self.assertEqual(resolved.configuration.lti_1p3_oidc_url, 'https://tool.example/oidc')
        self.assertEqual(resolved.configuration.lti_1p3_client_id, 'test-client-id')

    def test_selection_comes_from_the_settings_field_only(self):
        """Neither the legacy passport field, the external id nor the derived foreign key selects."""
        registration = registration_1p3()
        bound_elsewhere = make_block(external_config='external-configuration-id', lti_1p3_passport_id=str(uuid.uuid4()))
        LtiConfiguration.objects.create(
            location=bound_elsewhere.scope_ids.usage_id,
            version=LtiConfiguration.LTI_1P3,
            config_store=LtiConfiguration.CONFIG_ON_DB,
            reusable_configuration=registration,
        )

        with self.assertRaises(UnboundSelection) as raised:
            resolve(bound_elsewhere)

        self.assertIs(raised.exception.reason, ResolutionReason.UNBOUND)

    @ddt.data(
        ('not-a-uuid', ResolutionReason.MALFORMED),
        ('00000000-0000-0000-0000-000000000000', ResolutionReason.NONEXISTENT),
    )
    @ddt.unpack
    def test_unusable_reference_is_a_typed_unresolved_registration(self, reference, reason):
        with self.assertRaises(UnresolvedRegistration) as raised:
            resolve(make_block(reusable_configuration_id=reference))
        self.assertIs(raised.exception.reason, reason)

    def test_blank_reference_is_unbound_and_never_falls_back(self):
        with self.assertRaises(UnboundSelection) as raised:
            resolve(make_block(reusable_configuration_id=''))
        self.assertIs(raised.exception.reason, ResolutionReason.UNBOUND)

    def test_inactive_registration_is_typed(self):
        registration = registration_1p3(is_active=False, name='inactive registration')
        with self.assertRaises(UnresolvedRegistration) as raised:
            resolve(make_block(reusable_configuration_id=str(registration.passport_id)))
        self.assertIs(raised.exception.reason, ResolutionReason.INACTIVE)

    def test_registration_outside_the_destination_course_is_ineligible(self):
        registration = registration_1p3(context_type='course', context_key=OTHER_COURSE_KEY, name='other course')
        with self.assertRaises(UnresolvedRegistration) as raised:
            resolve(make_block(reusable_configuration_id=str(registration.passport_id)))
        self.assertIs(raised.exception.reason, ResolutionReason.INELIGIBLE)

    def test_missing_or_unknown_version_is_unsupported(self):
        for version in (None, 'lti_1p2'):
            with self.subTest(version=version):
                registration = registration_1p3()
                registration.version = version
                registration.save()
                with self.assertRaises(UnsupportedVersion) as raised:
                    resolve(make_block(reusable_configuration_id=str(registration.passport_id)))
                self.assertIs(raised.exception.reason, ResolutionReason.UNSUPPORTED_VERSION)

    def test_incomplete_registrations_are_typed(self):
        """Registration material a launch needs is its own typed reason, never a reselect."""
        incomplete_1p1 = registration_1p1(lti_1p1_client_key='', lti_1p1_client_secret='')
        no_keys_1p3 = make_reusable_configuration(
            generate_keys=False,
            lti_1p3_launch_url='https://tool.example/launch',
        )
        cases = (('lti 1.1 credentials', incomplete_1p1), ('lti 1.3 signing keys', no_keys_1p3))
        for label, registration in cases:
            with self.subTest(registration=label):
                with self.assertRaises(UnresolvedRegistration) as raised:
                    resolve(make_block(reusable_configuration_id=str(registration.passport_id)))
                self.assertIs(raised.exception.reason, ResolutionReason.INCOMPLETE)

    def test_1p1_launch_url_override_can_supply_a_registration_default(self):
        """The 1.1 Launch URL row is a connection default the placement may override."""
        registration = registration_1p1(lti_1p1_launch_url=None)
        with self.assertRaises(UnresolvedRegistration) as raised:
            resolve(make_block(reusable_configuration_id=str(registration.passport_id)))
        self.assertIs(raised.exception.reason, ResolutionReason.INCOMPLETE)

        override = make_block(
            reusable_configuration_id=str(registration.passport_id),
            placement_overrides={'launch_url': 'https://content.example/lesson-1'},
        )
        self.assertEqual(resolve(override).settings['launch_url'], 'https://content.example/lesson-1')

    def test_1p3_launch_url_override_can_supply_a_registration_default(self):
        registration = registration_1p3(lti_1p3_launch_url=None)
        with self.assertRaises(UnresolvedRegistration) as raised:
            resolve(make_block(reusable_configuration_id=str(registration.passport_id)))
        self.assertIs(raised.exception.reason, ResolutionReason.INCOMPLETE)

        override = make_block(
            reusable_configuration_id=str(registration.passport_id),
            placement_overrides={'lti_1p3_launch_url': 'https://content.example/lesson-2'},
        )
        self.assertEqual(resolve(override).settings['lti_1p3_launch_url'], 'https://content.example/lesson-2')

    def test_external_placement_keeps_its_own_mode_and_never_reads_the_selection(self):
        """CONFIG_EXTERNAL is the only independent mode; no selection or registration is read."""
        block = make_block(
            config_type='external',
            external_config='external-configuration-id',
            reusable_configuration_id='not-a-uuid',
            placement_overrides={'display_name': 'ignored'},
        )

        with self.assertNumQueries(0):
            resolved = resolve(block)

        self.assertTrue(resolved.external)
        self.assertIsNone(resolved.configuration)
        self.assertIsNone(resolved.version)
        self.assertEqual(resolved.settings, {})
        status = binding_status(block)
        self.assertIs(status.status, BindingState.OK)
        self.assertIsNone(status.reason)

    def test_resolution_reads_one_registration_and_writes_nothing(self):
        registration = registration_1p3()
        block = make_block(reusable_configuration_id=str(registration.passport_id), placement_overrides={'weight': 0})
        rows = (ReusableLtiConfiguration.objects.count(), LtiConfiguration.objects.count())

        with CaptureQueriesContext(connection) as captured:
            resolve(block)
            binding_status(block)

        self.assertTrue(captured.captured_queries, 'resolution reads the registration from the database')
        for query in captured.captured_queries:
            self.assertTrue(query['sql'].lstrip().upper().startswith('SELECT'), query['sql'])
        self.assertEqual(
            (ReusableLtiConfiguration.objects.count(), LtiConfiguration.objects.count()),
            rows,
        )
        self.assertEqual(block.placement_overrides, {'weight': 0})


class ResolvePublishedPlacementTests(TestCase):
    """J9: service callbacks resolve the published branch and nothing else."""

    def test_j9_published_and_draft_branches_resolve_their_own_content(self):
        published_registration = registration_1p3(display_name='Published default')
        draft_registration = registration_1p3(display_name='Draft default')
        published_block = make_block(reusable_configuration_id=str(published_registration.passport_id))
        draft_block = make_block(
            reusable_configuration_id=str(draft_registration.passport_id),
            placement_overrides={'display_name': 'Draft name'},
        )

        self.assertEqual(resolve(published_block).settings['display_name'], 'Published default')
        self.assertEqual(resolve(draft_block).settings['display_name'], 'Draft name')

        with patch(
            'lti_consumer.resolver.compat.load_published_xblock', return_value=published_block,
        ) as load_published:
            resolved = resolve_published(published_block.scope_ids.usage_id)

        self.assertEqual(resolved.settings['display_name'], 'Published default')
        load_published.assert_called_once_with(published_block.scope_ids.usage_id)

    def test_an_inactive_registration_resolves_only_with_the_verification_opt_in(self):
        """An inactive selection is denied by default and kept only for verification."""
        registration = registration_1p3(is_active=False)
        block = make_block(reusable_configuration_id=str(registration.passport_id))

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=block):
            with self.assertRaises(UnresolvedRegistration) as raised:
                resolve_published(block.scope_ids.usage_id)
            self.assertIs(raised.exception.reason, ResolutionReason.INACTIVE)

            resolved = resolve_published(block.scope_ids.usage_id, require_active=False)

        self.assertEqual(resolved.configuration.passport_id, registration.passport_id)
        self.assertEqual(resolved.version, ReusableLtiConfiguration.LTI_1P3)

    def test_the_verification_opt_in_keeps_the_coverage_check(self):
        """Skipping only the active gate keeps every other binding check intact."""
        registration = registration_1p3(
            context_type='course',
            context_key=OTHER_COURSE_KEY,
            is_active=False,
        )
        block = make_block(reusable_configuration_id=str(registration.passport_id))

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=block), \
                self.assertRaises(UnresolvedRegistration) as raised:
            resolve_published(block.scope_ids.usage_id, require_active=False)

        self.assertIs(raised.exception.reason, ResolutionReason.INELIGIBLE)

    def test_a_keyset_binding_does_not_need_a_launch_url(self):
        """A keyset read needs the published selection and identity, not a launch URL."""
        registration = registration_1p3(lti_1p3_launch_url='')
        block = make_block(reusable_configuration_id=str(registration.passport_id))

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=block):
            with self.assertRaises(UnresolvedRegistration) as raised:
                resolve_published(block.scope_ids.usage_id)
            self.assertIs(raised.exception.reason, ResolutionReason.INCOMPLETE)

            binding = resolve_published_binding(block.scope_ids.usage_id)

        self.assertEqual(binding.configuration.passport_id, registration.passport_id)
        self.assertEqual(binding.version, ReusableLtiConfiguration.LTI_1P3)
        self.assertFalse(binding.external)

    def test_a_keyset_binding_never_reads_the_placement_overrides(self):
        """A keyset has no placement settings, so malformed overrides cannot hide it."""
        registration = registration_1p3()
        block = make_block(
            reusable_configuration_id=str(registration.passport_id),
            placement_overrides={'display_name': 'Placement name'},
        )

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=block), \
                patch('lti_consumer.resolver._placement_overrides') as overrides, \
                patch('lti_consumer.resolver._merged_settings') as merged_settings:
            binding = resolve_published_binding(block.scope_ids.usage_id)

        overrides.assert_not_called()
        merged_settings.assert_not_called()
        self.assertEqual(binding.configuration.passport_id, registration.passport_id)

    def test_a_keyset_binding_keeps_the_selection_and_coverage_checks(self):
        """Only the launch-only checks and the active gate are skipped, never the binding."""
        registration = registration_1p3(
            context_type='course',
            context_key=OTHER_COURSE_KEY,
            is_active=False,
        )
        ineligible_block = make_block(reusable_configuration_id=str(registration.passport_id))
        unbound_block = make_block()

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=ineligible_block), \
                self.assertRaises(UnresolvedRegistration) as raised:
            resolve_published_binding(ineligible_block.scope_ids.usage_id)

        self.assertIs(raised.exception.reason, ResolutionReason.INELIGIBLE)

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=unbound_block), \
                self.assertRaises(UnboundSelection):
            resolve_published_binding(unbound_block.scope_ids.usage_id)

    def test_a_keyset_binding_denies_a_missing_published_block(self):
        """No published branch is a typed denial, never a library or draft substitute."""
        block = make_block(reusable_configuration_id=str(registration_1p3().passport_id))

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=None), \
                patch('lti_consumer.plugin.compat.load_enough_xblock') as draft_load:
            with self.assertRaises(MissingPublishedBlock):
                resolve_published_binding(block.scope_ids.usage_id)

        draft_load.assert_not_called()

    def test_j9_missing_published_block_is_typed_and_never_falls_back_to_the_draft(self):
        draft_block = make_block(reusable_configuration_id=str(registration_1p3().passport_id))

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=None), \
                patch('lti_consumer.plugin.compat.load_enough_xblock', return_value=draft_block) as draft_load:
            with self.assertRaises(MissingPublishedBlock) as raised:
                resolve_published(draft_block.scope_ids.usage_id)

        self.assertIs(raised.exception.reason, ResolutionReason.MISSING_PUBLISHED_BLOCK)
        self.assertEqual(raised.exception.usage_key, draft_block.scope_ids.usage_id)
        draft_load.assert_not_called()


class BindingStatusTests(TestCase):
    """binding_status reports the selection facts as values, for authoring surfaces."""

    def binding_cases(self):
        """Return (label, block, expected status, expected reason) for every binding fact."""
        site_registration = registration_1p3()
        inactive_registration = registration_1p3(is_active=False)
        other_course_registration = registration_1p3(context_type='course', context_key=OTHER_COURSE_KEY)
        return (
            ('bound', make_block(reusable_configuration_id=str(site_registration.passport_id)),
             BindingState.OK, None),
            ('blank', make_block(reusable_configuration_id=''),
             BindingState.UNBOUND, ResolutionReason.UNBOUND),
            ('malformed', make_block(reusable_configuration_id='not-a-uuid'),
             BindingState.STALE, ResolutionReason.MALFORMED),
            ('nonexistent', make_block(reusable_configuration_id=str(uuid.uuid4())),
             BindingState.STALE, ResolutionReason.NONEXISTENT),
            ('inactive', make_block(reusable_configuration_id=str(inactive_registration.passport_id)),
             BindingState.STALE, ResolutionReason.INACTIVE),
            ('ineligible', make_block(reusable_configuration_id=str(other_course_registration.passport_id)),
             BindingState.INELIGIBLE, ResolutionReason.INELIGIBLE),
        )

    def test_binding_status_reports_each_authoring_state_and_its_reason(self):
        for label, block, expected_status, expected_reason in self.binding_cases():
            with self.subTest(state=label):
                status = binding_status(block)
                self.assertIs(status.status, expected_status)
                self.assertIs(status.reason, expected_reason)
                # A reason exists exactly when the state is not ok.
                self.assertEqual(status.reason is None, status.status is BindingState.OK)

    def test_binding_status_and_resolve_report_the_same_facts(self):
        """One validation helper serves both entry points; only the failure shape differs."""
        for label, block, expected_status, expected_reason in self.binding_cases():
            with self.subTest(state=label):
                if expected_status is BindingState.OK:
                    self.assertIsNotNone(resolve(block).configuration)
                else:
                    with self.assertRaises(PlacementResolutionError) as raised:
                        resolve(block)
                    self.assertIs(raised.exception.reason, expected_reason)

    def test_binding_status_ignores_version_and_completeness_which_only_launch_reports(self):
        """A selectable registration stays a binding fact even when its launch is unusable."""
        no_keys = make_reusable_configuration(generate_keys=False, lti_1p3_launch_url='https://tool.example/launch')
        unversioned = registration_1p3()
        unversioned.version = None
        unversioned.save()
        for label, registration in (('no keys', no_keys), ('no version', unversioned)):
            with self.subTest(registration=label):
                block = make_block(reusable_configuration_id=str(registration.passport_id))
                status = binding_status(block)
                self.assertIs(status.status, BindingState.OK)
                self.assertIsNone(status.reason)
                with self.assertRaises(PlacementResolutionError):
                    resolve(block)


class UnrecognizedDestinationTests(TestCase):
    """J9 fail-closed: a destination with no recognized course covers nothing.

    No library feature and no library-specific rule is added; a non-course destination
    simply has no recognized coverage, so it resolves as ineligible like any other
    uncovered destination, and both entry points report the same fact.
    """

    def test_placement_without_a_recognized_course_is_ineligible(self):
        """No recognized destination course means no coverage, whatever the context type."""
        library = LibraryLocator.from_string('library-v1:Org+Library')
        registrations = (
            ('site', registration_1p3()),
            ('organization', registration_1p3(context_type='organization', context_key='org')),
            ('course', registration_1p3(context_type='course', context_key=COURSE_KEY)),
            ('unassigned', registration_1p3(context_type=None, context_key='')),
        )
        for label, registration in registrations:
            with self.subTest(context=label):
                block = make_block(
                    course_key=library,
                    reusable_configuration_id=str(registration.passport_id),
                )
                destination = block.scope_ids.usage_id.context_key
                self.assertIsInstance(destination, LibraryLocator)
                self.assertNotIsInstance(destination, CourseLocator)

                status = binding_status(block)
                self.assertIs(status.status, BindingState.INELIGIBLE)
                self.assertIs(status.reason, ResolutionReason.INELIGIBLE)

                with self.assertRaises(UnresolvedRegistration) as raised:
                    resolve(block)
                self.assertIs(raised.exception.reason, ResolutionReason.INELIGIBLE)


class LoadPublishedXblockAdapterTests(SimpleTestCase):
    """The published loader asks the platform for the published branch and nothing else.

    The platform boundary is faked at the module level, as the real modulestore is not a
    dependency of this repository; the loader itself is the code under test.
    """

    def fake_platform(self, store, item_not_found):
        """Install a fake xmodule.modulestore boundary that records what the loader asks for."""
        xmodule = types.ModuleType('xmodule')
        xmodule.__path__ = []
        modulestore_module = types.ModuleType('xmodule.modulestore')
        modulestore_module.ModuleStoreEnum = types.SimpleNamespace(
            BranchName=types.SimpleNamespace(published='published-branch'),
        )
        django_module = types.ModuleType('xmodule.modulestore.django')
        django_module.modulestore = Mock(return_value=store)
        exceptions_module = types.ModuleType('xmodule.modulestore.exceptions')
        exceptions_module.ItemNotFoundError = item_not_found
        xmodule.modulestore = modulestore_module
        modulestore_module.django = django_module
        modulestore_module.exceptions = exceptions_module
        return patch.dict(sys.modules, {
            'xmodule': xmodule,
            'xmodule.modulestore': modulestore_module,
            'xmodule.modulestore.django': django_module,
            'xmodule.modulestore.exceptions': exceptions_module,
        })

    def test_published_branch_is_requested_by_key_and_not_by_revision(self):
        published_block = make_block()
        store = Mock()
        store.get_item.return_value = published_block
        with self.fake_platform(store, type('ItemNotFoundError', (Exception,), {})):
            loaded = load_published_xblock(published_block.scope_ids.usage_id)

        self.assertIs(loaded, published_block)
        store.get_item.assert_called_once_with(
            published_block.scope_ids.usage_id.for_branch('published-branch'),
        )

    def test_missing_published_version_is_not_an_error_at_the_boundary(self):
        store = Mock()
        item_not_found = type('ItemNotFoundError', (Exception,), {})
        store.get_item.side_effect = item_not_found('no published version')
        with self.fake_platform(store, item_not_found):
            self.assertIsNone(load_published_xblock(make_block().scope_ids.usage_id))


class CoverageSourceOfTruthTests(TestCase):
    """The resolver never re-implements the coverage rule: it calls the shared predicate."""

    def test_resolver_uses_the_shared_coverage_predicate(self):
        registration = registration_1p3(context_type='site')
        block = make_block(reusable_configuration_id=str(registration.passport_id))
        with patch('lti_consumer.resolver.covers_course', return_value=False) as shared_predicate:
            with self.assertRaises(UnresolvedRegistration) as raised:
                resolve(block)
        shared_predicate.assert_called_once()
        self.assertIs(raised.exception.reason, ResolutionReason.INELIGIBLE)

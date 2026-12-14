"""
Unit tests for the resolved grading field descriptors.

The platform reads grading metadata through plain attribute access, while storage, export
and authoring use read_from. The host block is a workbench block and the grading resolution
is a mock, so no database is needed.
"""
from unittest.mock import patch

from django.test import SimpleTestCase
from xblock.fields import Boolean, Float

from lti_consumer.fields import declared_field, read_authored
from lti_consumer.lti_xblock import LtiConsumerXBlock
from lti_consumer.tests.test_utils import make_xblock


@patch.object(LtiConsumerXBlock, '_get_grading_settings')
class ResolvedGradingFieldTests(SimpleTestCase):
    """One grading field, an effective attribute read and an authored storage read."""

    def setUp(self):
        self.xblock = make_xblock('lti_consumer', LtiConsumerXBlock, {})

    def test_the_declared_field_type_is_kept(self, _grading):
        """The resolved fields stay their declared field classes.

        Override validation, the editor and the platform's possibly-scored check read the
        declared class, so these stay Boolean and Float.
        """
        self.assertIsInstance(declared_field(LtiConsumerXBlock, 'has_score'), Boolean)
        self.assertIsInstance(declared_field(LtiConsumerXBlock, 'weight'), Float)
        self.assertTrue(declared_field(LtiConsumerXBlock, 'has_score'))

    def test_an_attribute_read_is_the_resolved_setting(self, grading):
        """A readable grading value comes from the placement resolution, not storage."""
        grading.return_value = (True, 4)

        self.assertIs(self.xblock.has_score, True)
        self.assertEqual(self.xblock.weight, 4.0)
        self.assertIsInstance(self.xblock.weight, float)

    def test_a_falsy_resolution_is_reported_as_authored(self, grading):
        """An explicit falsy grading override stays False and 0, never a default."""
        grading.return_value = (False, 0)

        self.assertIs(self.xblock.has_score, False)
        self.assertEqual(self.xblock.weight, 0.0)

    def test_no_authoritative_settings_read_not_scorable(self, grading):
        """A placement with no grading settings reports not scorable instead of raising."""
        grading.return_value = (None, None)

        self.assertIs(self.xblock.has_score, False)
        self.assertEqual(self.xblock.weight, 0.0)

    def test_every_read_asks_the_host_again(self, grading):
        """No effective value is cached, so a fresh resolution is seen on the next read."""
        grading.side_effect = [(True, 2.5), (True, 7.0)]

        self.assertEqual(self.xblock.weight, 2.5)
        self.assertEqual(self.xblock.weight, 7.0)
        self.assertEqual(grading.call_count, 2)

    def test_a_storage_read_keeps_the_authored_value(self, grading):
        """read_from is the save, export and authoring contract: it never resolves."""
        self.xblock.has_score = False
        self.xblock.weight = 9.0
        grading.side_effect = AssertionError('a storage read must not resolve grading')

        self.assertIs(read_authored(self.xblock, 'has_score'), False)
        self.assertEqual(read_authored(self.xblock, 'weight'), 9.0)

    def test_a_read_never_writes_the_field(self, grading):
        """A resolved read stores nothing, so neither export nor save sees a default."""
        grading.return_value = (True, 2.5)

        self.assertIs(self.xblock.has_score, True)
        self.assertEqual(self.xblock.weight, 2.5)

        self.assertFalse(declared_field(self.xblock, 'has_score').is_set_on(self.xblock))
        self.assertFalse(declared_field(self.xblock, 'weight').is_set_on(self.xblock))
        self.assertEqual(read_authored(self.xblock, 'weight'), 1.0)

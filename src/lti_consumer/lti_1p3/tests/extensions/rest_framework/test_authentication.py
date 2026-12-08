"""
Unit tests for LTI 1.3 consumer implementation
"""

from unittest.mock import MagicMock, patch

import ddt
from Cryptodome.PublicKey import RSA
from django.test.testcases import TestCase
from opaque_keys.edx.keys import UsageKey
from rest_framework import exceptions

from lti_consumer.exceptions import ReusableConfigurationUnavailable
from lti_consumer.lti_1p3.consumer import LtiConsumer1p3
from lti_consumer.lti_1p3.extensions.rest_framework.authentication import Lti1p3ApiAuthentication
from lti_consumer.lti_xblock import LtiConsumerXBlock
from lti_consumer.models import LtiConfiguration
from lti_consumer.tests.test_utils import make_reusable_configuration, make_xblock

# Variables required for testing and verification
ISS = "http://test-platform.example/"
OIDC_URL = "http://test-platform/oidc"
LAUNCH_URL = "http://test-platform/launch"
REDIRECT_URIS = [LAUNCH_URL]
CLIENT_ID = "1"
DEPLOYMENT_ID = "1"
NONCE = "1234"
STATE = "ABCD"
# Consider storing a fixed key
RSA_KEY_ID = "1"
RSA_KEY = RSA.generate(2048).export_key('PEM')


@ddt.ddt
class TestLtiAuthentication(TestCase):
    """
    Unit tests for Lti1p3ApiAuthentication class
    """
    def setUp(self):
        super().setUp()

        # Set up consumer
        self.lti_consumer = LtiConsumer1p3(
            iss=ISS,
            lti_oidc_url=OIDC_URL,
            lti_launch_url=LAUNCH_URL,
            client_id=CLIENT_ID,
            deployment_id=DEPLOYMENT_ID,
            rsa_key=RSA_KEY,
            rsa_key_id=RSA_KEY_ID,
            redirect_uris=REDIRECT_URIS,
            # Use the same key for testing purposes
            tool_key=RSA_KEY,
        )

        # Create LTI Configuration
        self.location = UsageKey.from_string('block-v1:course+test+2020+type@problem+block@auth')
        self.registration = make_reusable_configuration(
            lti_1p3_launch_url='http://tool.example/launch',
        )
        self.lti_configuration = LtiConfiguration.objects.create(
            version=LtiConfiguration.LTI_1P3,
            location=self.location,
        )

        published_block = make_xblock('lti_consumer', LtiConsumerXBlock, {
            'reusable_configuration_id': str(self.registration.passport_id),
        })
        published_block.scope_ids = published_block.scope_ids._replace(
            usage_id=self.location, def_id=self.location,
        )
        self._published_patch = patch(
            'lti_consumer.resolver.compat.load_published_xblock',
            return_value=published_block,
        )
        self.addCleanup(self._published_patch.stop)
        self._published_patch.start()

        # Patch call that retrieves config from modulestore
        # We're not testing the model here
        self._lti_block_patch = patch(
            'lti_consumer.models.LtiConfiguration.get_lti_consumer',
            return_value=self.lti_consumer,
        )
        self.addCleanup(self._lti_block_patch.stop)
        self._lti_block_patch.start()

    def _make_request(self):
        """
        Returns a Mock Request that can be used to test the LTI auth.
        """
        mock_request = MagicMock()

        # Generate a valid access token
        token = self.lti_consumer.key_handler.encode_and_sign(
            {
                "sub": self.lti_consumer.client_id,
                "iss": self.lti_consumer.iss,
                "scopes": "",
            },
            expiration=3600
        )
        mock_request.headers = {
            "Authorization": f"Bearer {token}",
        }

        # Set the lti config id in the "url"
        mock_request.parser_context = {"kwargs": {
            "lti_config_id": self.lti_configuration.id,
        }}

        return mock_request

    @ddt.data(
        None,
        "",
        "Bearer",
        "Bearer invalid token",
        # Valid token format, but cannot be decoded
        "Bearer invalid",
    )
    def test_invalid_auth_token(self, token):
        """
        Test invalid and auth token in auth mechanism.
        """
        mock_request = self._make_request()

        # Either set invalid token or clear headers
        if token is not None:
            mock_request.headers = {
                "Authorization": token,
            }
        else:
            mock_request.headers = {}

        with self.assertRaises(exceptions.AuthenticationFailed):
            auth = Lti1p3ApiAuthentication()
            auth.authenticate(mock_request)

    def test_no_lti_config(self):
        """
        Test that the login is invalid if LTI config doesn't exist.
        """
        mock_request = self._make_request()
        mock_request.parser_context = {"kwargs": {
            "lti_config_id": 0,  # Django id field is never zero
        }}

        with self.assertRaises(exceptions.AuthenticationFailed):
            auth = Lti1p3ApiAuthentication()
            auth.authenticate(mock_request)

    def test_a_malformed_config_id_is_denied(self):
        """
        A non-numeric config ID in the URL is an authentication denial, not a server error.
        """
        mock_request = self._make_request()
        mock_request.parser_context = {"kwargs": {"lti_config_id": 'not-a-config-id'}}

        with self.assertRaises(exceptions.AuthenticationFailed):
            Lti1p3ApiAuthentication().authenticate(mock_request)

    def test_a_placement_without_a_published_block_is_denied(self):
        """
        A placement with no published branch cannot serve an LTI Advantage request.
        """
        mock_request = self._make_request()

        with patch('lti_consumer.resolver.compat.load_published_xblock', return_value=None):
            with self.assertRaises(exceptions.AuthenticationFailed):
                Lti1p3ApiAuthentication().authenticate(mock_request)

    def test_an_unbound_published_placement_is_denied(self):
        """
        A published placement with no selected registration is denied at the auth seam.
        """
        mock_request = self._make_request()
        unbound_block = make_xblock('lti_consumer', LtiConsumerXBlock, {})
        unbound_block.scope_ids = unbound_block.scope_ids._replace(
            usage_id=self.location, def_id=self.location,
        )

        with patch(
            'lti_consumer.resolver.compat.load_published_xblock',
            return_value=unbound_block,
        ):
            with self.assertRaises(exceptions.AuthenticationFailed):
                Lti1p3ApiAuthentication().authenticate(mock_request)

    def test_a_failed_consumer_build_is_denied(self):
        """
        A registration that cannot build a usable consumer is an authentication denial.
        """
        mock_request = self._make_request()

        with patch(
            'lti_consumer.models.LtiConfiguration.get_lti_consumer',
            side_effect=ReusableConfigurationUnavailable('The registration has no signing key.'),
        ):
            with self.assertRaises(exceptions.AuthenticationFailed):
                Lti1p3ApiAuthentication().authenticate(mock_request)

    def test_an_unexpected_platform_failure_surfaces(self):
        """
        A modulestore or platform failure is reported as itself, not as an auth denial.
        """
        mock_request = self._make_request()

        with patch(
            'lti_consumer.resolver.compat.load_published_xblock',
            side_effect=RuntimeError('modulestore unavailable'),
        ):
            with self.assertRaises(RuntimeError):
                Lti1p3ApiAuthentication().authenticate(mock_request)

    def test_lti_login_succeeds(self):
        """
        Test if login successful and that the LTI Consumer and token
        are attached to request.
        """
        mock_request = self._make_request()

        # Run auth
        auth = Lti1p3ApiAuthentication()
        auth.authenticate(mock_request)

        # Check request
        self.assertEqual(mock_request.lti_consumer, self.lti_consumer)
        self.assertEqual(
            mock_request.lti_resolved.configuration.passport_id,
            self.registration.passport_id,
        )

    def test_an_issued_token_authenticates_after_registration_deactivation(self):
        """
        Existing bearer tokens stay verifiable; deactivation only stops new issuance.
        """
        self.registration.is_active = False
        self.registration.save()
        mock_request = self._make_request()

        Lti1p3ApiAuthentication().authenticate(mock_request)

        self.assertEqual(mock_request.lti_consumer, self.lti_consumer)

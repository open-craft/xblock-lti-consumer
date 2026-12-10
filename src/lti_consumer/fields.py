"""Grading fields whose attribute read is the placement's effective setting.

Attribute access resolves has_score/weight from the registration plus placement
overrides, for the platform's grading readers. read_from returns the authored value
that save, export, import and Studio use. Nothing is cached or written; each read asks
the block again.
"""

from xblock.fields import Boolean, Field, Float

__all__ = [
    'ResolvedGradingSwitch',
    'ResolvedGradingWeight',
    'declared_field',
    'read_authored',
]


def declared_field(xblock, name):
    """Return the field object that storage, export and the authoring view use."""
    return xblock.fields[name]


def read_authored(xblock, name):
    """Return the authored value from storage, not the live field.

    Content keeps what was authored: save, export and Studio read here.
    """
    return declared_field(xblock, name).read_from(xblock)


class _ResolvedGradingField:
    """Read one grading setting from the host block's placement resolution.

    _get_grading_settings() returns (has_score, weight); None means no authoritative
    setting, so the field reports its not-scorable default instead of raising. read_from
    does not resolve, so exported content cannot pick up a registration default.
    """

    # Index into the host block's (has_score, weight) pair.
    grading_member = 0
    # Reported when the placement has no authoritative grading settings.
    not_scorable_default = None

    def __get__(self, xblock, xblock_class=None):
        if xblock is None:
            return self
        grading = xblock._get_grading_settings()
        value = grading[self.grading_member]
        # The declared field type coerces: Boolean stays bool, Float stays float.
        return self.enforce_type(  # pylint: disable=no-member
            self.not_scorable_default if value is None else value
        )

    def read_from(self, xblock):
        """Return the authored value; save, export and Studio write no resolved default."""
        return Field.__get__(self, xblock, xblock.__class__)


class ResolvedGradingSwitch(_ResolvedGradingField, Boolean):
    """Boolean field that reads the placement's effective grading switch."""

    grading_member = 0
    not_scorable_default = False


class ResolvedGradingWeight(_ResolvedGradingField, Float):
    """Float field that reads the placement's effective grade weight."""

    grading_member = 1
    not_scorable_default = 0.0

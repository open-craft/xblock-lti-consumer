"""Gradebook reads must reflect registration defaults without baking them into course exports."""

from xblock.fields import Boolean, Field, Float

__all__ = [
    'ResolvedGradingSwitch',
    'ResolvedGradingWeight',
    'declared_field',
    'read_authored',
]


def declared_field(xblock, name):
    return xblock.fields[name]


def read_authored(xblock, name):
    return declared_field(xblock, name).read_from(xblock)


class _ResolvedGradingField:
    """read_from must not resolve, or exported content would absorb a registration default."""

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
        """Save, export and Studio keep the authored value."""
        return Field.__get__(self, xblock, xblock.__class__)


class ResolvedGradingSwitch(_ResolvedGradingField, Boolean):
    grading_member = 0
    not_scorable_default = False


class ResolvedGradingWeight(_ResolvedGradingField, Float):
    grading_member = 1
    not_scorable_default = 0.0

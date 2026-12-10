"""Grading fields whose attribute read is the placement's effective setting.

A reusable placement takes has_score and weight from its registration with the placement's
overrides applied. Attribute access returns that effective value, which is what the
platform's grading readers ask for, while read_from returns the authored value that save,
export, import and Studio use. Every read asks the host block again, so an edited
registration or override shows up on the next read; nothing is cached or written.
"""

from xblock.fields import Boolean, Field, Float

__all__ = [
    'ResolvedGradingSwitch',
    'ResolvedGradingWeight',
    'declared_field',
    'read_authored',
]


def declared_field(xblock, name):
    """Return one block field object, the view storage, export and authoring use."""
    return xblock.fields[name]


def read_authored(xblock, name):
    """Return one block field's authored value, through storage rather than the live field.

    Content is never rewritten with a resolved value: save, export and Studio use this read.
    """
    return declared_field(xblock, name).read_from(xblock)


class _ResolvedGradingField:
    """Read one grading setting from the host block's placement resolution.

    The host block's _get_grading_settings() returns (has_score, weight), where None means
    the placement has no authoritative grading settings. A field still has to report a
    value, so that case returns the field type's not-scorable default rather than raising.
    read_from never resolves, so export, save and a Studio form cannot materialise a
    registration default into the content.
    """

    # Index into the host block's (has_score, weight) pair.
    grading_member = 0
    # What a placement without authoritative grading settings reports for this field.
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
        """Return the authored value: save, export and Studio never materialise a default."""
        return Field.__get__(self, xblock, xblock.__class__)


class ResolvedGradingSwitch(_ResolvedGradingField, Boolean):
    """A Boolean field whose read is the placement's effective grading switch."""

    grading_member = 0
    not_scorable_default = False


class ResolvedGradingWeight(_ResolvedGradingField, Float):
    """A Float field whose read is the placement's effective grade weight."""

    grading_member = 1
    not_scorable_default = 0.0

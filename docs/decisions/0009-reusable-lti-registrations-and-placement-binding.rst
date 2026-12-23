Reusable LTI registrations and placement binding
------------------------------------------------

Status
======

Accepted.

Context
========

The same LTI tool is often used in several courses, and the settings for it
are copied into each block. Presentation settings and tool identity can end
up duplicated in every placement, while credentials have to be rotated one
block at a time and every author retypes a configuration the platform
already holds.

The registration and the placement answer to different owners. Credentials,
endpoints, signing material and the PII a tool receives are platform
objects, managed by staff with authority over a site, an organization or a
course. Presentation and grading choices belong to the placement and its
author.

Course authors edit a draft, and learners read published content. Placement
settings that live in the database bypass that draft and publish cycle,
because a database row has no published version an author can inspect before
release.

Some sites already share a registration through an external provider. This
decision covers the registrations the platform stores itself.

Legacy blocks keep their settings per block, including an LTI 1.1 launch
URL, so converting them has to leave each block behaving as it does today.

Decision
========

Store the tool registration once, as a reusable configuration, and keep the
placement's own settings as authored content that names the registration it
uses.

What lives on the registration
------------------------------

``ReusableLtiConfiguration`` holds one tool registration: the LTI version,
the client key and secret, the launch and redirect endpoints, the signing
keys, the Advantage and Deep Linking settings, the PII a tool receives, and
the default value of every field a placement may override.

Its identity is ``passport_id``, a uuid for the configuration. The ``name`` is a label: it must be non-blank
when a configuration is created or explicitly renamed, and it may repeat,
because identity never comes from the name.

Because the registration is shared rather than copied, rotating a
credential or changing an inherited endpoint takes one edit, and a
placement using the default picks the change up on its next read. A
placement can override some fields from the reusable configuration. A
placement that overrides a field keeps its own value, so an overridden
launch URL keeps working after the registration's default changes. The
lti version belongs to the registration: the protocol is decided once per
registration, and every placement selecting it uses that version.

What lives on the placement
---------------------------

Two XBlock fields on the placement carry the authored part, both in
``Scope.settings`` and so both part of the published block:

``reusable_configuration_id``
    The selected registration, by ``passport_id``. Blank means the author
    has selected nothing yet.

``placement_overrides``
    Explicit placement values, keyed by field name. A key that is absent
    inherits the registration's default, while a present key is an override
    even when it holds ``''``, ``False``, ``0`` or ``[]``, so grading
    off and a zero weight stay distinct from inheritance. ``None`` is not
    an inheritance marker, and a key outside the allowlist changes nothing.

The allowlist below is the exact set of fields a placement may set. Every
other field belongs only to the registration:

.. list-table::
   :header-rows: 1
   :widths: 30 24 30

   * - Field
     - XBlock field
     - Registration field
   * - Launch URL (LTI 1.1)
     - ``launch_url``
     - ``lti_1p1_launch_url``
   * - Launch URL (LTI 1.3)
     - ``lti_1p3_launch_url``
     - ``lti_1p3_launch_url``
   * - Display Name
     - ``display_name``
     - ``display_name``
   * - Enable Grading
     - ``has_score``
     - ``enable_grading``
   * - Grade Weight
     - ``weight``
     - ``grade_weight``
   * - Accept Grades After Due Date
     - ``accept_grades_past_due``
     - ``accept_grades_after_due_date``
   * - Hide External Tool
     - ``hide_launch``
     - ``hide_external_tool``
   * - Open Tool In
     - ``launch_target``
     - ``open_tool_in``
   * - In-Line Height
     - ``inline_height``
     - ``inline_height``
   * - Modal Height
     - ``modal_height``
     - ``modal_height``
   * - Modal Width
     - ``modal_width``
     - ``modal_width``
   * - Launch Button Text
     - ``button_text``
     - ``launch_button_text``
   * - Send Extra Parameters
     - ``enable_processors``
     - ``send_extra_parameters``
   * - Custom Parameters
     - ``custom_parameters``
     - ``custom_parameters``

``PLACEMENT_OVERRIDE_ALLOWLIST`` in ``src/lti_consumer/resolver.py`` mirrors
the table, recording the XBlock field and registration field for each row.
Change the table and the constant in the same change. The resolver and the
placement field validation read the constant, and so will the planned cutover
command, which converts legacy LTI blocks to reusable configurations while
preserving each block's effective settings.

Both launch URLs are overridable. Legacy LTI 1.1 blocks carry their own
launch URL, and LTI 1.1 tools commonly have no Deep Linking to vary content
another way, so for those tools the launch URL is often the only
per-placement difference.

A blank selection is not the same as a reference that is invalid,
unavailable or ineligible, and each state is reported for what it is. Blank
means the author has chosen no registration; a reference that cannot be used
is not silently replaced by another field, another registration or a new
one. A launch fails when the placement has no eligible registration, and an
eligible registration can still be unusable for launch.

This allowlist applies to placements that select a reusable configuration. A
placement in external mode selects no registration and keeps its own field
values, so the allowlist does not apply to it
(:doc:`0006-pluggable-lti-configuration`).

Eligibility
-----------

Eligibility depends on the registration's Creation Context and the
destination, not on the actor. ``covers_course`` in
``src/lti_consumer/reusable_context.py`` implements the current rule, and
``src/lti_consumer/resolver.py`` enforces it when resolving a placement.

Managing reusable configurations requires an authenticated, active account;
an inactive account has no authority. A selected registration must be active
for normal use. Verification reads may opt out of the active check, but they
still enforce coverage.

* A site context covers every course.
* An organization context covers courses whose organization matches its
  stored key.
* A course context covers that course and run only. It ignores branch and
  version and does not cover another run of the same course.
* A configuration with no context is unassigned. It covers nothing, and only
  Global Staff can manage or assign it.
* A blank placement selection is unbound, separate from a malformed, unknown,
  inactive or ineligible reference.

For CCX, a parent-course context covers every CCX running under that course.
A CCX context covers only that custom course, not its parent or sibling CCX.
Site and organization contexts cover a CCX destination by site or
organization. Only Global Staff can create or manage a CCX course context.
Libraries are out of scope: there is no library context type, and a library
destination is not eligible.

Duplicate, paste and import
---------------------------

Duplicating, pasting or importing a block never creates a copy of its
registration.

* **Duplicate:** The duplicate uses the same registration as the original
  block.
* **Paste:** Studio reuses the registration if it covers the destination
  course. Otherwise, Studio blocks the paste and tells the author why.
* **Import:** Studio also reuses the registration if it exists and covers
  the destination course. Unlike a paste, an import can proceed even if
  the reference is missing, malformed or ineligible. Studio leaves the
  reference unchanged. The block cannot launch, and the author sees a
  warning when they open or preview it.

On import, Studio reads ``reusable_configuration_id`` first. It falls back
to ``lti_1p3_passport_id`` only if ``reusable_configuration_id`` is absent,
not if it is explicitly blank.

TODO (pending product confirmation): this ADR does not decide course re-run
behavior for reusable selections and overrides. The duplicate, paste and
import rules above do not imply a re-run policy.

Publish and the effective value
-------------------------------

Both fields are edited on the draft and reach learners only when the block
is published.

A learner launch, and any service callback that resolves a placement's
settings, reads the published block only. If the block has no published
version, the read fails; there is no draft fallback.

An effective value comes from two places: an explicit value in the published
``placement_overrides`` wins, and an absent key inherits the registration's
default as it stands at read time.

::

    Studio draft
      reusable_configuration_id, placement_overrides
          |
          | publish
          v
    Published block                                 Platform
      reusable_configuration_id  --selects-->  ReusableLtiConfiguration
                                               (+ shared defaults)
      placement_overrides
          |
          +--> effective value: an explicit override wins, and an
               absent key inherits the registration's default

Publishing does not snapshot the defaults. A published block that inherits
a default follows a change to it without republishing, while an explicit
published override keeps its value until the author publishes a different
one.

Legacy blocks
-------------

The planned conversion applies the allowlist to each legacy block so that a
converted placement keeps its current behaviour and no legacy setting is
dropped silently. An allowlisted field becomes an explicit override, even
when its value equals the registration's. A configuration-only field that
differs from the registration is a direct conflict, and that block is not
converted.

The placement service row
-------------------------

A placement's service state, such as its line items, Deep Linking content,
AGS ownership and proctoring state, stays on its ``LtiConfiguration`` row
where one exists. That row is not the source of the placement's settings or
of its selection, and resolving a selection neither creates nor repairs the
row.

The ``reusable_configuration`` foreign key on the row is derived service
state. It never supplies a placement's selection, identity or version at
runtime, and a read never writes it.

Its only planned use is a published-usage index: which published blocks
currently select which registration. Such an index covers published content
only, excludes drafts and never-published blocks, is rebuildable, and loses
an entry when the block stops being published or is deleted. That index is
planned, not built: the foreign key exists today, and no index, count or
lifecycle is implemented.

Consequences
============

The runtime change and the cutover command must ship in the same release.
Existing LTI 1.1 and 1.3 blocks that need conversion cannot launch on the
new runtime until they have a valid registration selection.

A conflict does not block the rest of the cutover. The command skips that
block, leaves it unbound and reports the block and conflicting settings to
the operator. The cutover can finish with warnings. After resolving the
conflict, the operator reruns the command to restore launches for that
block. Already converted blocks stay unchanged.

For LTI 1.1, conversion reads legacy course passports and block IDs, and
launches then use the selected registration for credentials. Deprecating the
course's ``lti_passports`` setting and the block's ``lti_id`` field requires
a separate DEPR.

The cutover will provision missing ``LtiConfiguration`` rows for converted
placements, including blocks that have never launched. For new and imported
blocks, publication will provision the row, not the first launch. Course
re-run behaviour remains open pending product confirmation.

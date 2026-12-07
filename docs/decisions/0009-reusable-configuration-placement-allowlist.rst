Reusable Configuration: Placement Override Allowlist
----------------------------------------------------

Status
======

Accepted. This is a transcription of Appendix A of "Reusable LTI config:
Functional Requirements" (the "Which settings are reusable?" allocation),
recorded in the repository so that the placement resolver and the legacy
cutover share one reviewable list. Recorded 2026-12-03.

Context
========

A reusable configuration supplies the default value of every LTI field. A
placement (an LTI Consumer XBlock that references a configuration) may
override only the fields marked "Yes" in the table below. Every other field
is configuration-only: a placement never stores it, and a legacy block whose
effective value for one of those fields differs from its configuration's
stored value is reported as a direct conflict during the cutover instead of
being converted.

Decision
========

The placement override allowlist is exactly the set of rows marked "Yes"
below. One constant in the code base (the placement resolver's allowlist,
also imported by the cutover's override materializer) mirrors this table,
and a unit test parses this file to assert that the constant and the table
agree. B1b records the XBlock field name for each row next to the constant.

The table reproduces Appendix A. Single backticks from the source are
doubled for reStructuredText; the wording is otherwise unchanged.

.. list-table::
   :header-rows: 1
   :widths: 28 10 16 16 30

   * - Field name
     - Override?
     - Required?
     - Validation
     - Comments
   * - **Connections & Security**
     -
     -
     -
     -
   * - LTI Configuration Name (new)
     - -
     - Yes
     - Unique across site
     - Name that authors will use to find the configuration. In LTI store, ``slug`` is currently used for this purpose.
   * - LTI Version
     - -
     - Default: LTI 1.3
     - -
     -
   * - Launch URL (currently LTI 1.1 URL)
     - Yes
     - Yes
     - URL
     - At present, override for ``Launch URL`` is only available for LTI 1.3. However, it's usually the 1.1 tools that require this override to change content in placement because 1.1 don't have deep linking. We should consider adding this override for LTI 1.1 as well. (new)
   * - LTI Key (currently LTI 1.1 Key)
     - -
     - Yes
     - Non-empty, no space
     -
   * - LTI Secret (currently LTI 1.1 Secret)
     - -
     - Yes
     - Non-empty, no space
     -
   * - Launch URL
     - Yes
     - Yes
     - URL
     -
   * - Login Initiation URL (OIDC)
     - -
     - Yes
     - URL
     -
   * - Registered Redirect URIs
     - -
     - Yes
     - URL
     -
   * - Share Username
     - -
     - Default: FALSE
     - -
     -
   * - Share Full Name
     - -
     - Default: FALSE
     - -
     -
   * - Share Email
     - -
     - Default: FALSE
     - -
     -
   * - Data Sharing Notice
     - -
     - -
     - -
     -
   * - Require user confirmation
     - -
     - Default: FALSE
     - -
     -
   * - Client ID
     - -
     - Yes
     - Non-empty, no space
     -
   * - Deployment ID
     - -
     - Yes
     - Non-empty, no space
     -
   * - **Advantage Services**
     -
     -
     -
     -
   * - Deep Linking
     - -
     - Default: FALSE
     - -
     -
   * - Deep Linking Launch URL
     - -
     - Yes
     - URL
     -
   * - Assignment and Grades Services (AGS)
     - -
     - Default: FALSE
     - -
     -
   * - Gradebook Access Mode
     - -
     - Default: Declarative
     - -
     -
   * - Names & Roles Provisioning Services (NRPS)
     - -
     - Default: FALSE
     - -
     -
   * - Tool Public Key Mode
     - -
     - Default: Declarative
     - -
     -
   * - Tool Public Key
     - -
     - Default: Pub Key
     - -
     -
   * - **Placement Defaults**
     -
     -
     -
     -
   * - Display Name
     - Yes
     - -
     - Not sure
     - This is the placement label. For DeepLinking, its default value should come from ``lineItem.label``, falling back to user provided name.
   * - Enable Grading
     - Yes
     - Default: FALSE
     - -
     -
   * - Grade Weight
     - Yes
     - Default: 1
     - -
     -
   * - Accept Grades After Due Date
     - Yes
     - Default: TRUE
     - -
     -
   * - Hide External Tool
     - Yes
     - Default: False
     - -
     -
   * - Open Tool In
     - Yes
     - Default: Inline
     - -
     -
   * - In-Line Height
     - Yes
     - Default: 800px
     - -
     -
   * - Modal Height
     - Yes
     - Default: 80%
     - -
     -
   * - Modal Width
     - Yes
     - Default: 80%
     - -
     -
   * - Launch Button Text
     - Yes
     - -
     - -
     -
   * - Send Extra Parameters
     - Yes
     - Default: FALSE
     - -
     -
   * - Custom Parameters
     - Yes
     - -
     - -
     -

Where later decisions supersede the requirements text
=====================================================

1. **Blank values.** Appendix A says "A blank placement value inherits the
   configuration value." Superseded: inherit means the key is absent from
   the placement's ``placement_overrides`` settings dictionary; a present key
   holding ``''``, ``False``, ``0`` or ``[]`` is an override, and ``None`` is
   rejected as an inheritance marker.
2. **Name uniqueness.** Appendix A requires the configuration name to be
   unique across the site. Superseded by the implemented service layer: a
   name must be non-blank for new configurations and explicit renames but may
   duplicate an existing name; a configuration's identity is its
   ``passport_id``, never its name.
3. **LTI 1.1 launch URL override.** Appendix A marks this override
   "(new)": it is not available in the current LTI 1.1 workflow. It is part
   of the allowlist, because legacy LTI 1.1 blocks carry a per-block launch
   URL today and the cutover needs this override to represent them
   faithfully. The registration supplies the launch URL as the default; an
   explicit placement override may replace it.

Consequences
============

- The resolver merges a configuration's defaults with the placement's
  ``placement_overrides`` for the allowlisted fields only; every other field
  always comes from the configuration.
- The cutover turns every allowlisted legacy effective value into an explicit
  override, even when it equals the configuration's default, and reports a
  differing non-allowlisted value as a direct conflict.
- Changing the allowlist means editing this table and the constant together;
  the parsing test fails the build when they disagree.

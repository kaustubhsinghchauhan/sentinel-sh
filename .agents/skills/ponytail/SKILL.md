---
name: ponytail
description: Project-local Ponytail workflow for direct, small, verified engineering changes.
---

# Ponytail for Sentinel-Sh

This instruction-only adaptation follows the upstream
[Ponytail skill](https://github.com/DietrichGebert/ponytail/tree/main/skills/ponytail)
in its default full mode.

Read affected code and trace normal entry points before editing. Reuse project
helpers, then standard-library or installed tools. Choose the smallest readable
change that delivers the requested behavior across callers, configuration, and
tests. Preserve input validation, error handling, and security checks. Avoid
speculative features and dependencies. Verify consequential logic with a focused
test and report any material verification gap.

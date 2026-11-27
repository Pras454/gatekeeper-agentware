# Fixture repository

A tiny calculator with two intentionally broken edge cases. Gatekeeper
copies this directory into a per-run sandbox, reproduces the failing
tests there, and patches only the sandbox copy. This fixture is never
modified by a run.

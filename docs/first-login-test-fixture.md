# First-login regression tests

User no longer ships a first-login command that connects to the TEST
database. The historical journal and restoration logic lives under
`core/user-service/tests/historical_fixtures` for disposable databases.

The tests cover preparation, inspection, restoration and baseline checks.
They verify that interrupted writes preserve the original identity mapping
and that restoration refuses unrelated profile changes. Retiring the command
does not alter an existing database or delete any journal.

See [Plane startup](features/plane-startup.md) for the current runtime boundary.

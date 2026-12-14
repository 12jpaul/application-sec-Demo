"""
Add a MySQL FULLTEXT index on Listing.title + Listing.description.

This index enables the ORM ``__search`` lookup used in the listings search
endpoint (T7/SR-07: keyword search via Django ORM, never raw SQL).

The migration is a no-op on SQLite (used by CI and test environments) so
test runs do not fail.  The index is applied automatically on MySQL via the
``database_forwards`` override.
"""

from django.db import migrations


class _ConditionalSQL(migrations.RunSQL):
    """RunSQL subclass that skips execution on non-MySQL backends."""

    def database_forwards(self, app_label, schema_editor, from_state, to_state):
        if schema_editor.connection.vendor == "mysql":
            super().database_forwards(app_label, schema_editor, from_state, to_state)

    def database_backwards(self, app_label, schema_editor, from_state, to_state):
        if schema_editor.connection.vendor == "mysql":
            super().database_backwards(app_label, schema_editor, from_state, to_state)


class Migration(migrations.Migration):
    dependencies = [
        ("listings", "0001_initial"),
    ]

    operations = [
        # T7/SR-07: FULLTEXT index enables efficient full-text keyword search
        # via the ORM __search lookup on MySQL.  No raw SQL is used in queries.
        _ConditionalSQL(
            sql="""
                ALTER TABLE listings_listing
                ADD FULLTEXT INDEX idx_listing_fulltext (title, description);
            """,
            reverse_sql="""
                ALTER TABLE listings_listing
                DROP INDEX idx_listing_fulltext;
            """,
            state_operations=[],  # no Python-side model state changes
        ),
    ]

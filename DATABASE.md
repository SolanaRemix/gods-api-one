# Database

No database or schema is configured in the current repository. No migrations
have been created or applied.

The planned authoritative store is a tenant-aware relational database. Before
persisting tenant-owned data, define versioned migrations with foreign keys,
unique constraints, indexes, explicit transaction boundaries, and a tested
tenant authorization strategy. Keep credentials encrypted separately from
ordinary application records, and define retention and backup procedures before
production use.

Do not represent planned entities in this document as existing tables. The
candidate entities and tenant-isolation requirements are in the project
directive; schema choices remain unimplemented.

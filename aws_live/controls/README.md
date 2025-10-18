# Controls Snippets

Starter snippets that align with the default registry checks:

- `s3_default_encryption.jmespath` – evaluates whether an S3 bucket enforces default encryption (`default_encryption`).
- `s3_public_access.jmespath` – evaluates whether a bucket has any public ACL or bucket policy (`!is_public`).
- `kms_rotation_enabled.jmespath` – determines whether a customer managed key has rotation enabled (`rotation_enabled`).

SQL-based checks can target the `resources` table created by `state.py`. Example skeleton:

```sql
SELECT resource_id, properties
FROM resources
WHERE resource_type = 'aws:kms:key'
  AND (properties->>'rotation_enabled')::boolean = false;
```

Add new snippets here and reference their logic from `registry.yaml` when adding future controls.

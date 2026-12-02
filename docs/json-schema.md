# JSON output

The inspection report schema starts at integer version `1`. Fields use `snake_case`; `sections` is sorted by section name and then address, and `checks` by stable check ID. There are no timestamps, host details, or input paths in the report. ELF is enabled by default; PE reports are available only when the optional `pe` feature is enabled and remain experimental.

The report contains:

- `schema_version`: integer, currently `1`.
- `format`: `ELF` or `PE` (PE requires the optional feature).
- `class`: `ELF32`, `ELF64`, `PE32`, or `PE32+`.
- `endianness`: `little` or `big` (PE is little-endian).
- `architecture`: architecture name from the parser.
- `entry_point`: unsigned format-reported entry address (PE exposes its RVA).
- `sections`: array of `{ name, address, size }` summaries sorted by name then address.
- `checks`: array of stable check results sorted by check ID. Each includes `id`, `title`, `status`, `severity`, `evidence`, and `references`. Status values serialize as `enabled`, `disabled`, `partial`, `unknown`, or `not_applicable`; severity values serialize as `info`, `low`, `medium`, or `high`.

The `class`, `architecture`, and `entry_point` values are format-specific summaries. `entry_point` is the value reported by the parser; for PE it is the image-relative entry-point address. `checksec --json` and `list-checks --json` return `{ "schema_version": 1, "checks": [...] }` envelopes. SARIF uses its own required top-level `version` field and is not governed by this JSON report schema.

The core API's default resource limits are 512 MiB of input, 50,000 sections, 1,024 bytes per section name, and 100,000 inspected dynamic symbols. Callers can override these limits with `InspectOptions`.

Adding optional fields is an additive minor change. Renaming, removing, or changing the meaning of a field requires a schema version bump and migration note. A machine-readable JSON Schema and schema-generation check are not yet provided.

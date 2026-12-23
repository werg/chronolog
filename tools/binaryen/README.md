Two patches for Binaryen 123 (`version_123`), which change how long Asyncify takes and nothing it emits. They serve until
Asyncify itself goes ([docs/OWN_PAUSING.md](../../docs/OWN_PAUSING.md)).

- `coalesce-neighbours.patch`: which locals can share a slot is found from a local's neighbours, not from a row of all locals.
- `liveness-order.patch`: liveness flows from the last block to the first.

Seconds for a resumable build of four Python libraries, on the same machine. All builds of a library had the same SHA-256.

| | npm `binaryen` 123 | built with native Wasm exceptions | with both patches as well |
|---|---|---|---|
| `_cext` | 19.4 | 11.6 | 9.0 |
| `_imaging` | 44.2 | 25.3 | 20.2 |
| `_generator` | 176.8 | 127.1 | 33.6 |
| `mtrand` | 192.0 | 156.7 | 24.2 |

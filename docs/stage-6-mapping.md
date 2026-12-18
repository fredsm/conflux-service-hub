# Stage 6D–6F — Mapping, validation and content conversion

Status: the internal processing library now implements bounded JSON mapping,
validation and conversion on schema 12. Existing HTTP Proxy/API Relay traffic
is not changed; direct processing and pipeline attachment execution are 6G–6I.
The existing pipeline registry persists and recompiles these definitions without
additional database migrations.

## 6D — Structured mapping

`json-map` requires JSON input and preserves the JSON format. It accepts
an ordered mapping configuration:

```json
{
  "id": "map-routing",
  "operation": "json-map",
  "mapping": {
    "mode": "construct",
    "rules": [
      {"action":"copy","from":"/origin/lat","path":"/locations/0/lat"},
      {"action":"copy","from":"/origin/lon","path":"/locations/0/lon"},
      {"action":"copy","from":"/destination","path":"/locations/1"},
      {"action":"set","path":"/costing","value":"auto"}
    ]
  }
}
```

Construct starts with an empty object; preserve starts from a detached copy
of the input. Copy and convert read from the original input; move reads and
removes from the current output (preserve only). Remove operates on the current
output (preserve only). Set writes a typed JSON literal. Default writes only
if the path is missing; existing null is not missing. Convert explicitly
converts a scalar to string, number, integer or boolean. Mapping errors fail
the whole execution. No partial output is returned. Root is the explicit
empty JSON Pointer. A root array can be initialized by setting the root to
an empty array, then adding items in order. Missing intermediate containers
are created according to the next token; existing container types are
retained. Array indices must be canonical nonnegative indices, within bounds,
and no sparse holes are created. Removal shifts later array entries.
RFC 6901 escapes ~0 and ~1 are supported; missing copy/move sources fail.

JSON parser preserves exact decimal number tokens, rejects duplicate keys and
bounds complexity. Comparisons and integer checks use exact rational values;
numeric string conversions reject invalid numbers, token lengths over 128 and
exponents outside -128..128. Integer results are limited to 128 digits.
JSON output is deterministic compact JSON; it is not a canonical signature
format. No date arithmetic or freeform expression execution is supported.

## 6E — Validation and conditions

`json-validate` checks rules by JSON Pointer and preserves its input bytes:

```json
{
 "id":"validate",
 "operation":"json-validate",
 "validation":{"rules":[
  {"path":"/origin/lat","required":true,"type":"number","min":-90,"max":90},
  {"path":"/mode","required":true,"type":"string","enum":["driving","walking"]},
  {"path":"/name","type":"string","min_length":1,"max_length":128}
 ]}
}
```

Types: null, string, boolean, number, integer, object and array. Optional
missing fields are skipped; required fields must exist (use type to reject
null). Numeric ranges are inclusive; lengths count Unicode code points,
array elements or object members. Enum equality compares structured values
and numeric values exactly.

Any step with JSON input that preserves its input format can include a
`when` condition, e.g. `{"path":"/mode","operator":"eq","value":"walking"}`.
Operators: exists, not-exists, eq, ne, lt, lte, gt, gte. Missing comparison
paths evaluate false; numeric comparisons require numbers. No arbitrary
scripts, regex execution, loops or client-selected operations are allowed.

## 6F — Conversion

The `convert` operation accepts `conversion: {"encoding":"..."}`.
The compiler checks every step's input/output format and the pipeline's
declared output format. Format-changing conditional steps are rejected.

| Encoding | Input | Output |
|---|---|---|
| base64-encode, hex-encode | bytes, text, JSON | text |
| base64-decode, hex-decode | text | bytes |
| url-encode, url-decode | text | text |
| bytes-to-text | bytes | text |
| text-to-bytes | text | bytes |
| text-to-json | text | JSON |
| json-to-text | JSON | text |
| json-to-form | JSON object | text |
| form-to-json | text | JSON |
| text-template | JSON | text |

Base64 uses strict padded standard encoding; hexadecimal output is lowercase.
URL component conversion uses percent-encoding, not form '+' semantics.
JSON/form conversion supports flat scalar fields and scalar arrays as repeated
keys; nested objects and null are rejected, and empty arrays emit no fields.
Form input produces strings or arrays of strings, never implicit numbers.
Form keys are sorted on output; repeated values retain order. JSON-to-text
returns its original serialized bytes as text.

Text templates use only literal text and JSON Pointer placeholders:
`{"encoding":"text-template","template":"q={{/query}}","escape":"url-component"}`.
Escape is explicitly text (plain text, not HTML), url-component, or
json-string (a complete quoted JSON string). Only scalar fields are accepted;
no code, loops, expressions or arbitrary interpolation of secrets.

## Bounds and verification

Existing 8 MiB payload, 32-step, 30-second and 64 MiB shared working-buffer
defaults remain. Structured operations have additional limits:
256 KiB JSON/form input and JSON output, 32 nesting levels, 4096 tree nodes,
1024 array/object members, 32 rules/placeholders per operation, 4096 template
bytes and 1024 JSON Pointer bytes. Advanced plans reserve more working buffer
capacity before execution, including structured parser scratch allowance.
Each expansion checks size/complexity before returning, and every mapping
rule checks its intermediate tree before another rule can expand it. This
is a conservative admission budget rather than a total Go heap guarantee.
Non-processing HTTP streaming is unchanged.

Both CI workflows remain required. Unit tests cover mapping, exact numbers,
escaping, conditional validation, conversion round trips, malformed inputs,
strict configuration, detached plans and expansion limits. A Stage 5 HTTP
metrics observation ordering fix publishes status/error counters before the
terminal outcome, avoiding a transient inconsistent snapshot in the race test.

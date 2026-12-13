# szl-eclipse

<!-- szl:header v1 -->
<!-- Native identity: szl-brand@4309f6fce89179331b0b3ed8c99494e76c5be256; Orbit v2 icon. -->
<p>
  <a href="https://github.com/szl-holdings">
    <img src="https://raw.githubusercontent.com/szl-holdings/szl-brand/4309f6fce89179331b0b3ed8c99494e76c5be256/kit/logos/orbit-v2/suite/szl-icon-32.svg" alt="SZL Holdings — Orbit v2" width="32" height="32" />
  </a>
</p>

**Control before action. Evidence after.**

[Product](https://a-11-oy.com) · [Proof](https://a11oy.net) · [GitHub organization](https://github.com/szl-holdings)
<!-- /szl:header -->

[![PyPI](https://img.shields.io/pypi/v/szl-eclipse)](https://pypi.org/project/szl-eclipse/) [![Python](https://img.shields.io/pypi/pyversions/szl-eclipse)](https://pypi.org/project/szl-eclipse/) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/szl-holdings/szl-eclipse/badge)](https://scorecard.dev/viewer/?uri=github.com/szl-holdings/szl-eclipse)

## Scope and data boundary

The reports are explicitly `LOCAL_FIXTURE_VERIFIER_CONTROLS`, not retrieval, model-accuracy, or production-performance measurements. The excerpt does not state whether the repository is non-clinical or synthetic-only, or whether it prohibits PHI or patient data; these properties are UNKNOWN.

## Native plane verifier controls (v0.2)

The default in-memory fixture schema is not the native plane file schema.
Use `szl_eclipse.planes.plane_run(verify_paths, source, plane="retrieval")`
for a plane's `verify(paths) -> (errors, measured_paths)` callable. The adapter
writes the exact native JSON fields to temporary files; it never repairs or
re-hashes a mutation. The native positive control must be accepted before a
sensitivity score can be produced. A verifier that rejects everything yields
`INVALID-BASELINE`, and a crashing verifier yields `ERROR`, not a perfect score.

Reports include the complete golden chain, exact source metadata supplied by
the caller, each mutation input hash, the native verifier's errors, and a full
SHA-256 receipt. These are explicitly `LOCAL_FIXTURE_VERIFIER_CONTROLS`, not
retrieval, model-accuracy, or production-performance measurements. A valid
hash is integrity evidence, not signer identity or independent attestation.
The original CLI now prints its complete report and full receipt hash.

Your verifier catches tampering. **Prove it.**

szl-eclipse is mutation-testing for receipt verifiers: it attacks the verifier
under test with ten classes of doctored receipt chains and reports sensitivity
with a receipt of its own. A verifier that waves everything through scores
1/10 and is named BLIND-SPOT. The estate's reference verifier scores 10/10 —
and that score is recomputed, not asserted.

## The ten attack classes

metric tamper · receipt reorder · prev_hash swap · terminal truncation ·
lane rename · metric-key rename · precision drift · type confusion ·
empty chain · duplicate-lane injection

One honest nuance: mutating a chain without re-hashing always breaks the
chain — that is the receipt design working, not the verifier being clever.
Within-tolerance drift (`ALLOW-ONLY-WITHIN-TOLERANCE`) only applies to
honestly re-hashed chains, and the report says so per row.

The in-memory reference verifier rejects malformed chain containers, receipt
objects, and noncanonical payloads with an invalid decision. Its comparator
requires at least one shared numeric metric before reporting consistency;
matching lane names alone are not evidence of a comparison. Comparison still
uses shared metrics rather than imposing an identical-metric-schema policy.
Malformed result containers and numeric metrics that cannot be represented as
finite floats are invalid. Missing measurements and nonnumeric metric values
(including booleans) do not count as comparisons. The relative tolerance must
be a nonnegative number representable as a finite float; invalid caller
tolerances raise `ValueError`. Relative differences are scaled before
subtraction so extreme finite metrics cannot overflow the comparison.

## Usage

```bash
pip install -e . pytest && python -m pytest tests/ -q
python -m szl_eclipse.eclipse        # reference self-report
```

Point it at any verifier — yours, ours, the FastAPI planes':

```python
from szl_eclipse import eclipse_run

rep = eclipse_run(verify_fn=my_verify, cross_fn=my_crosscheck)
print(rep["state"], rep["sensitivity"], rep.get("blind_spots"))
```

The in-memory verifier must return `(bool, detail)` and the comparator must
return a JSON object with a `CONSISTENT`, `DIVERGENT`, `INVALID`, or
`INCOMPARABLE` verdict. Exceptions or malformed callback results produce an
`ERROR` report with no sensitivity score; a falsey error value is not a
successful tamper detection. Error reports include a phase and exception type
without retaining callback exception messages.

## Doctrine

- The harness accepts the verifier as a callable — no privileged reference.
- BLIND-SPOT names what slipped; there is no partial credit.
- The report's receipt is deterministic: same harness, same mutations, same hash.
- Python 3.11+, standard library only.

## What this is NOT

- These controls are not retrieval, model-accuracy, or production-performance measurements.
- A valid hash is integrity evidence, not signer identity or independent attestation.
- The default in-memory fixture schema is not the native plane file schema; the adapter writes the exact native JSON fields to temporary files and never repairs or re-hashes a mutation.
- A native positive control must be accepted before a sensitivity score can be produced; universal rejection yields `INVALID-BASELINE`, and a crashing verifier yields `ERROR`, not a perfect score.
- Mutating a chain without re-hashing always breaks the chain; within-tolerance drift (`ALLOW-ONLY-WITHIN-TOLERANCE`) applies only to honestly re-hashed chains.
- The comparator requires at least one shared numeric metric before reporting consistency; matching lane names alone are not evidence of a comparison.

## License

Apache-2.0 — canonical org text (see LICENSE pointer).

Estate on Hugging Face: models, datasets and Spaces are published under the [SZLHOLDINGS](https://huggingface.co/SZLHOLDINGS) org.

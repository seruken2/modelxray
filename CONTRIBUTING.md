# Contributing to @seruken/modelxray

Thanks for contributing to Seruken Lab open-source tooling!

## Local Testing
```bash
node --test test/*.test.js
```

## Guidelines
- Keep runtime code strictly zero-dependency pure ESM (`src/*.js`, zero external runtime imports).
- Preserve deterministic output shapes and SARIF 2.1.0 schema compatibility.
- Include unit tests covering new rules, regressions, and edge cases.

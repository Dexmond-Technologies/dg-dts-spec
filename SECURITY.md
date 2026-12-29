# Security Policy

## Reporting Vulnerabilities
To report a security issue in the DG-DTS specification, schema, conformance vectors, or reference verifiers, contact **`support@dexmond.com`** with a clear reproduction description. Do not open public issues containing exploitable inputs against live third-party DNS infrastructure.

## Local CLI Boundary Warning
`conformance/check_conformance.mjs` uses `require()` to load a user-supplied `--engine` JavaScript module. Run it **strictly** as a local operator CLI against trusted code. Never expose it behind a public web API or execute it against untrusted pull-request modules.

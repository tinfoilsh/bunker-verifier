# bunker-verifier

Go and TypeScript clients use this library to verify a Tinfoil Bunker or
Perimeter before opening a session. Both implementations check the deployed
configuration and image provenance, then use the Tinfoil SDK's attestation
evidence to identify the session key.

[Bunker security](https://docs.tinfoil.sh/bunkers/security)

## Development

```sh
go test -race ./...
go vet ./...
bun install --frozen-lockfile
bun run check
bun run test
```

## Reporting Vulnerabilities

Please report security vulnerabilities by either:

- Emailing [security@tinfoil.sh](mailto:security@tinfoil.sh)
- Opening an issue on GitHub on this repository

We aim to respond to (legitimate) security reports within 24 hours.

# Security policy

## Reporting a vulnerability

Report it privately, with [GitHub's form](https://github.com/pubisu/tsiam/security/advisories/new). Don't open a public issue.

Say which version you use (`tsiam version`), how to reproduce the problem, and what an attacker gains. Leave out real tokens, keys, and node names.

## Supported versions

Fixes go into a new release. Only the latest release is supported.

## Verifying a release

Images and binaries have signed provenance, which shows that this repository's workflows built them:

```sh
gh attestation verify oci://ghcr.io/pubisu/tsiam:latest --repo pubisu/tsiam
gh attestation verify tsiam-VERSION-linux-amd64 --repo pubisu/tsiam
```

Releases after `v0.1.1` have an SBOM for every binary, `tsiam-VERSION-OS-ARCH.cdx.json`, in CycloneDX format. Their images have one attached:

```sh
docker buildx imagetools inspect ghcr.io/pubisu/tsiam:latest --format '{{json .SBOM}}'
```

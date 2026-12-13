# WebAuthn attestation trust anchors

`yubico-fido.pem` holds the certificates Keycloak needs to verify a YubiKey's
attestation chain (master realm, `webAuthnPolicyAttestationConveyancePreference: direct`).
Public certificates, not secrets.

| SHA-256 (first 16 hex) | Subject | Issuer |
|---|---|---|
| `0fa1386f80eb8713` | Yubico U2F Root CA Serial 457200631 | self |
| `35f1a54b353bfb71` | Yubico FIDO Root CA Serial 450203556 | self |
| `62760c6a6ef91679` | Yubico Attestation Root 1 (firmware 5.7+) | self |
| `4698a1d3389c3ec6` | Yubico Attestation Intermediate A 1 | Attestation Root 1 |
| `d4cc3f456fdaf4e7` | Yubico Attestation Intermediate B 1 | Attestation Root 1 |
| `4ebabc9cbc964f72` | Yubico FIDO Attestation A 1 | Intermediate A 1 |
| `4eadda86ff62cff9` | Yubico FIDO Attestation B 1 | Intermediate B 1 |
| `3c6fe819adbd80af` | Yubico FIDO Attestation B2 1 | Intermediate B 1 |

Provenance (2026-12-13): the three roots are byte-identical in Yubico's
<https://developers.yubico.com/PKI/yubico-ca-certs.txt> and the FIDO Alliance
MDS3 blob (no. 309, <https://mds3.fidoalliance.org/>). The intermediates come
from MDS3 `attestationRootCertificates` and each verifies (`openssl verify`) to
Attestation Root 1. Yubico's PIV and OpenPGP roots are deliberately excluded.

To update: re-derive from both sources, compare, and change the realm
`webAuthnPolicyAcceptableAaguids` lists in the same PR.

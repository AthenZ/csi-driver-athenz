# csi-driver-athenz
csi-driver-athenz is a Container Storage Interface (CSI) driver plugin for Kubernetes, designed to work alongside cert-manager.


## Private key type

Set `csi.cert-manager.athenz.io/key-type` to choose the private key for the
service certificate and any role certificates. The values match Athenz SIA's
`key_type`, and are case-insensitive:

| Value | Key | CSR signature |
|---|---|---|
| `ec-p384` (default), `ec`, `ecdsa`, `p384` | EC P-384 | ECDSA with SHA-384 |
| `ec-p521`, `p521` | EC P-521 | ECDSA with SHA-512 |
| `ec-p256`, `p256` | EC P-256, for consumers that need the old default | ECDSA with SHA-256 |
| `rsa`, `rsa-2048` | RSA 2048 bits, SIA's default | SHA-256 with RSA |
| `rsa-3072` | RSA 3072 bits | SHA-384 with RSA |
| `rsa-4096` | RSA 4096 bits | SHA-512 with RSA |

RSA keys smaller than 2048 bits are not accepted. Unlike SIA, `ec` means P-384
here, and an empty value is P-384 rather than RSA. Any other value fails the
mount before a CertificateRequest is created. A new key is generated at every
renewal, so a changed value takes effect at the next one. A role certificate
that ZTS fails to renew is kept, with its key, until a retry succeeds (every 10
minutes), so it can keep the previous key type for a while: a working role
certificate comes first.

## PKCS#12 encoding

When the chart enables keystores (`app.driver.keystore.enabled`), the PKCS#12
file uses PBES2 with PBKDF2-HMAC-SHA-256, AES-256-CBC and a SHA-256 MAC: what
OpenSSL 3 and current JDKs write. Java 8u301, 11.0.12 and later read it. Set
`csi.cert-manager.athenz.io/pkcs12-encoding: legacy` for older Java readers, to
get the previous 3DES / RC2 encoding with a SHA-1 MAC. OpenSSL 3 and later read
that one only with `-legacy`. The only values are `modern` (the default) and
`legacy`.

## Role certificates

Set `csi.cert-manager.athenz.io/role-certs` to a comma-separated list of
`<domain>:role.<role>` to also receive Athenz role certificates. See
[docs/role-cert.md](docs/role-cert.md) for the file layout, refresh behavior and
the `csi.cert-manager.athenz.io/refresh-interval` caution.

## Notifying symlinks in an emptyDir

Set `csi.cert-manager.athenz.io/notify-emptydir` to the name of an emptyDir
volume in the same pod. After each certificate renewal and CA bundle update the
driver updates the timestamps of the symlinks directly inside that emptyDir, so a
directory watcher (such as Java's `WatchService`) on symlinks into this volume
sees a change. Only symlink entries are touched and the links are never followed.
At most 256 directory entries are examined, counting every entry type, so keep
the emptyDir small. A value that is not a DNS-1123 label, or is set but empty,
fails the mount. Failures while touching (missing directory, unexpected path,
permission) are only logged and never fail issuance or CA updates.

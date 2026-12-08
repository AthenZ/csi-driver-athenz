# csi-driver-athenz
csi-driver-athenz is a Container Storage Interface (CSI) driver plugin for Kubernetes, designed to work alongside cert-manager.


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

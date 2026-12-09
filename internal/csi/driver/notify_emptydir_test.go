/*
Copyright The Athenz Authors.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package driver

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cert-manager/csi-lib/metadata"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

var notifyOldTime = time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)

// realTempDir resolves the macOS /var -> /private/var link so paths compare cleanly.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return dir
}

func writeOldFile(t *testing.T, path string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))
	require.NoError(t, os.Chtimes(path, notifyOldTime, notifyOldTime))
}

func makeOldSymlink(t *testing.T, target, link string) {
	t.Helper()
	require.NoError(t, os.Symlink(target, link))
	ts := unix.NsecToTimespec(notifyOldTime.UnixNano())
	require.NoError(t, unix.UtimesNanoAt(unix.AT_FDCWD, link, []unix.Timespec{ts, ts}, unix.AT_SYMLINK_NOFOLLOW))
}

func statMtime(t *testing.T, path string) time.Time {
	t.Helper()
	fi, err := os.Stat(path)
	require.NoError(t, err)
	return fi.ModTime()
}

func lstatMtime(t *testing.T, path string) time.Time {
	t.Helper()
	fi, err := os.Lstat(path)
	require.NoError(t, err)
	return fi.ModTime()
}

func assertTouched(t *testing.T, path string) {
	t.Helper()
	assert.True(t, lstatMtime(t, path).After(notifyOldTime.Add(time.Hour)), "%s should have been touched", path)
}

func assertUntouched(t *testing.T, path string, lstat bool) {
	t.Helper()
	got := statMtime(t, path)
	if lstat {
		got = lstatMtime(t, path)
	}
	assert.True(t, got.Equal(notifyOldTime), "%s mtime changed to %s", path, got)
}

func Test_touchSymlinks_doesNotFollowLinks(t *testing.T) {
	root := realTempDir(t)
	volume := filepath.Join(root, "volume")
	emptyDir := filepath.Join(root, "emptydir")
	require.NoError(t, os.Mkdir(volume, 0o755))
	require.NoError(t, os.Mkdir(emptyDir, 0o755))

	cert := filepath.Join(volume, "service.pkcs12")
	writeOldFile(t, cert)
	link := filepath.Join(emptyDir, "service.p12")
	makeOldSymlink(t, cert, link)

	victim := filepath.Join(root, "victim")
	writeOldFile(t, victim)
	evil := filepath.Join(emptyDir, "evil")
	makeOldSymlink(t, victim, evil)

	dangling := filepath.Join(emptyDir, "dangling")
	makeOldSymlink(t, filepath.Join(root, "missing"), dangling)

	touched, err := touchSymlinks(emptyDir, time.Now())
	require.NoError(t, err)
	assert.Equal(t, 3, touched)

	assertTouched(t, link)
	assertTouched(t, evil)
	assertTouched(t, dangling)
	assertUntouched(t, cert, false)
	assertUntouched(t, victim, false)
}

func Test_touchSymlinks_onlyDirectSymlinks(t *testing.T) {
	root := realTempDir(t)
	emptyDir := filepath.Join(root, "emptydir")
	sub := filepath.Join(emptyDir, "sub")
	require.NoError(t, os.MkdirAll(sub, 0o755))

	target := filepath.Join(root, "target")
	writeOldFile(t, target)

	regular := filepath.Join(emptyDir, "regular")
	writeOldFile(t, regular)
	nested := filepath.Join(sub, "nested")
	makeOldSymlink(t, target, nested)
	require.NoError(t, os.Chtimes(sub, notifyOldTime, notifyOldTime))

	touched, err := touchSymlinks(emptyDir, time.Now())
	require.NoError(t, err)
	assert.Equal(t, 0, touched)

	assertUntouched(t, regular, true)
	assertUntouched(t, sub, true)
	assertUntouched(t, nested, true)
	assertUntouched(t, target, false)
}

func Test_touchSymlinks_refusesSymlinkedDir(t *testing.T) {
	root := realTempDir(t)
	realDir := filepath.Join(root, "real")
	require.NoError(t, os.Mkdir(realDir, 0o755))
	target := filepath.Join(root, "target")
	writeOldFile(t, target)
	inner := filepath.Join(realDir, "link")
	makeOldSymlink(t, target, inner)

	emptyDir := filepath.Join(root, "emptydir")
	require.NoError(t, os.Symlink(realDir, emptyDir))

	touched, err := touchSymlinks(emptyDir, time.Now())
	require.Error(t, err)
	assert.Equal(t, 0, touched)
	assertUntouched(t, inner, true)
	assertUntouched(t, target, false)
}

func Test_touchSymlinks_capsEntries(t *testing.T) {
	root := realTempDir(t)
	emptyDir := filepath.Join(root, "emptydir")
	require.NoError(t, os.Mkdir(emptyDir, 0o755))
	for i := 0; i < notifyEmptyDirMaxEntries+10; i++ {
		require.NoError(t, os.Symlink("/nonexistent", filepath.Join(emptyDir, fmt.Sprintf("l%03d", i))))
	}

	touched, err := touchSymlinks(emptyDir, time.Now())
	require.NoError(t, err)
	assert.Equal(t, notifyEmptyDirMaxEntries, touched)
}

func Test_touchSymlinks_missingDir(t *testing.T) {
	_, err := touchSymlinks(filepath.Join(realTempDir(t), "missing"), time.Now())
	require.Error(t, err)
}

func Test_emptyDirPath(t *testing.T) {
	good := "/var/lib/kubelet/pods/0f1e2d3c-uid/volumes/kubernetes.io~csi/athenz-certs/mount"
	got, err := emptyDirPath(good, "athenz")
	require.NoError(t, err)
	assert.Equal(t, "/var/lib/kubelet/pods/0f1e2d3c-uid/volumes/kubernetes.io~empty-dir/athenz", got)

	got, err = emptyDirPath("/k/pods/uid/volumes/kubernetes.io~csi/v/mount", "e")
	require.NoError(t, err)
	assert.Equal(t, "/k/pods/uid/volumes/kubernetes.io~empty-dir/e", got)

	for _, bad := range []string{
		"",
		"mount",
		"/mount",
		"var/lib/kubelet/pods/uid/volumes/kubernetes.io~csi/v/mount",
		"/var/lib/kubelet/pods/uid/volumes/kubernetes.io~csi/v/mount/",
		"/var/lib/kubelet/pods/uid/volumes/kubernetes.io~csi/v/data",
		"/var/lib/kubelet/pods/uid/volumes/kubernetes.io~empty-dir/v/mount",
		"/var/lib/kubelet/pods/uid/vols/kubernetes.io~csi/v/mount",
		"/var/lib/kubelet/pod/uid/volumes/kubernetes.io~csi/v/mount",
		"/var/lib/kubelet/pods/volumes/kubernetes.io~csi/v/mount",
		"/var/lib/kubelet/pods/uid/volumes/kubernetes.io~csi/mount",
		"/var/lib/kubelet/pods/uid/volumes/kubernetes.io~csi/../v/mount",
		"/var/lib/kubelet/pods/uid/volumes/kubernetes.io~csi//mount",
		"/volumes/kubernetes.io~csi/v/mount",
		"/pods/volumes/kubernetes.io~csi/v/mount",
	} {
		_, err := emptyDirPath(bad, "athenz")
		assert.Error(t, err, "%q should be rejected", bad)
	}
}

func Test_parseNotifyEmptyDir(t *testing.T) {
	got, err := parseNotifyEmptyDir(map[string]string{})
	require.NoError(t, err)
	assert.Empty(t, got)

	for _, ok := range []string{"athenz", "a", "certs-1", "0abc", strings.Repeat("a", 63)} {
		got, err := parseNotifyEmptyDir(map[string]string{attrNotifyEmptyDir: ok})
		require.NoError(t, err, ok)
		assert.Equal(t, ok, got)
	}

	for _, bad := range []string{"", "a/b", "..", ".", "UPPER", "a.b", "-a", "a-", "a b", strings.Repeat("a", 64)} {
		_, err := parseNotifyEmptyDir(map[string]string{attrNotifyEmptyDir: bad})
		assert.Error(t, err, "%q should be rejected", bad)
	}
}

func Test_generateRequest_rejectsInvalidNotifyEmptyDir(t *testing.T) {
	d := &Driver{trustDomain: "athenz.io"}
	meta := metadata.Metadata{
		VolumeID: "vol-id",
		VolumeContext: map[string]string{
			"csi.storage.k8s.io/serviceAccount.tokens": `{"":{"token":"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6InYwIn0.eyJhdWQiOlsiaHR0cHM6Ly96dHMuYXRoZW56LmlvL3p0cy92MSJdLCJleHAiOjIwMjYyMzY5NjIsImlhdCI6MTY5MDI0Njc5MywiaXNzIjoiaHR0cHM6Ly9rdWJlcm5ldGVzLmRlZmF1bHQuc3ZjLmNsdXN0ZXIubG9jYWwiLCJrdWJlcm5ldGVzLmlvIjp7Im5hbWVzcGFjZSI6InNhbmRib3giLCJwb2QiOnsibmFtZSI6Im15LWNzaS1hcHAtNTQ3OGM0ZDRjZC1nNjQ4ayIsInVpZCI6ImZlNWYwOWUxLTE3N2MtNGFjZS1iNzE5LWJmMjk5MmQ3MTAyNiJ9LCJzZXJ2aWNlYWNjb3VudCI6eyJuYW1lIjoiYXRoZW56LmV4YW1wbGUiLCJ1aWQiOiI2NGNhYjY2MC0wMjk2LTQ5MzItYmMxMC05ZWJlNWRkMzBlMjcifX0sIm5iZiI6MTY5MDI0Njc5Mywic3ViIjoic3lzdGVtOnNlcnZpY2VhY2NvdW50OnNhbmRib3g6YXRoZW56LmV4YW1wbGUifQ.sig","expirationTimestamp":"2023-07-13T01:16:41Z"}}`,
			attrNotifyEmptyDir:                         "../athenz",
		},
	}

	_, err := d.generateRequest(meta)
	require.Error(t, err)
	assert.Contains(t, err.Error(), attrNotifyEmptyDir)

	meta.VolumeContext[attrNotifyEmptyDir] = "athenz"
	_, err = d.generateRequest(meta)
	require.NoError(t, err)
}

// notifyTargetPath lays out a kubelet pod dir under root and returns the CSI target path.
func notifyTargetPath(t *testing.T, root string) (targetPath, volumesDir string) {
	t.Helper()
	volumesDir = filepath.Join(root, "pods", "uid", "volumes")
	targetPath = filepath.Join(volumesDir, "kubernetes.io~csi", "athenz-certs", "mount")
	require.NoError(t, os.MkdirAll(targetPath, 0o755))
	return targetPath, volumesDir
}

func Test_writeKeypair_notifiesEmptyDirSymlinks(t *testing.T) {
	leafpk, leafPEM, d, store, meta := keystoreFixture(t)
	root := realTempDir(t)
	targetPath, volumesDir := notifyTargetPath(t, root)
	emptyDir := filepath.Join(volumesDir, "kubernetes.io~empty-dir", "athenz")
	require.NoError(t, os.MkdirAll(emptyDir, 0o755))

	cert := filepath.Join(targetPath, "service.pkcs12")
	writeOldFile(t, cert)
	link := filepath.Join(emptyDir, "service.p12")
	makeOldSymlink(t, cert, link)

	meta.TargetPath = targetPath
	meta.VolumeContext = map[string]string{attrNotifyEmptyDir: "athenz"}
	require.NoError(t, d.writeKeypair(meta, leafpk, leafPEM, nil))

	assertTouched(t, link)
	assertUntouched(t, cert, false)

	got, err := store.ReadMetadata("vol-id")
	require.NoError(t, err)
	require.NotNil(t, got.NextIssuanceTime)
}

func Test_writeKeypair_notifyFailureDoesNotFailIssuance(t *testing.T) {
	for name, setup := range map[string]func(t *testing.T, meta *metadata.Metadata){
		"emptyDir missing": func(t *testing.T, meta *metadata.Metadata) {
			meta.TargetPath, _ = notifyTargetPath(t, realTempDir(t))
		},
		"malformed target path": func(t *testing.T, meta *metadata.Metadata) {
			meta.TargetPath = "/not/a/kubelet/path"
		},
	} {
		t.Run(name, func(t *testing.T) {
			leafpk, leafPEM, d, store, meta := keystoreFixture(t)
			meta.VolumeContext = map[string]string{attrNotifyEmptyDir: "athenz"}
			setup(t, &meta)

			require.NoError(t, d.writeKeypair(meta, leafpk, leafPEM, nil))

			files, err := store.ReadFiles("vol-id")
			require.NoError(t, err)
			assert.Contains(t, files, "tls.crt")
			got, err := store.ReadMetadata("vol-id")
			require.NoError(t, err)
			require.NotNil(t, got.NextIssuanceTime)
		})
	}
}

func Test_updateRootCAFiles_notifiesEmptyDirSymlinks(t *testing.T) {
	for name, wrap := range map[string]func(*fakeCAStore) volumeStore{
		"in-place":   func(s *fakeCAStore) volumeStore { return &fakeSingleFileCAStore{fakeCAStore: s} },
		"atomic-dir": func(s *fakeCAStore) volumeStore { return s },
	} {
		t.Run(name, func(t *testing.T) {
			targetPath, volumesDir := notifyTargetPath(t, realTempDir(t))
			emptyDir := filepath.Join(volumesDir, "kubernetes.io~empty-dir", "athenz")
			require.NoError(t, os.MkdirAll(emptyDir, 0o755))
			ca := filepath.Join(targetPath, "ca.crt")
			writeOldFile(t, ca)
			link := filepath.Join(emptyDir, "ca.pem")
			makeOldSymlink(t, ca, link)

			inner := newFakeCAStore("vol-id", map[string][]byte{
				"tls.crt": []byte("cert"), "tls.key": []byte("key"), "ca.crt": []byte("ca-old"),
			})
			inner.volumeContext = map[string]string{attrNotifyEmptyDir: "athenz"}
			inner.targetPath = targetPath

			require.NoError(t, newTestCAManager(wrap(inner), "ca-new").updateRootCAFiles())

			assert.Equal(t, []byte("ca-new"), inner.files["vol-id"]["ca.crt"])
			assertTouched(t, link)
			assertUntouched(t, ca, false)
		})
	}
}

func Test_updateRootCAFiles_notifyFailureDoesNotFailUpdate(t *testing.T) {
	for name, wrap := range map[string]func(*fakeCAStore) volumeStore{
		"in-place":   func(s *fakeCAStore) volumeStore { return &fakeSingleFileCAStore{fakeCAStore: s} },
		"atomic-dir": func(s *fakeCAStore) volumeStore { return s },
	} {
		t.Run(name, func(t *testing.T) {
			targetPath, _ := notifyTargetPath(t, realTempDir(t))
			inner := newFakeCAStore("vol-id", map[string][]byte{
				"tls.crt": []byte("cert"), "tls.key": []byte("key"), "ca.crt": []byte("ca-old"),
			})
			inner.volumeContext = map[string]string{attrNotifyEmptyDir: "athenz"}
			inner.targetPath = targetPath

			require.NoError(t, newTestCAManager(wrap(inner), "ca-new").updateRootCAFiles())
			assert.Equal(t, []byte("ca-new"), inner.files["vol-id"]["ca.crt"])
		})
	}
}

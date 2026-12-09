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
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cert-manager/csi-lib/metadata"
	"github.com/go-logr/logr"
	"golang.org/x/sys/unix"
	"k8s.io/apimachinery/pkg/util/validation"
)

// notifyEmptyDirMaxEntries bounds the work a tenant can cause by filling the emptyDir.
const notifyEmptyDirMaxEntries = 256

// parseNotifyEmptyDir returns the emptyDir volume name to notify, or "" when the attribute is absent.
func parseNotifyEmptyDir(volumeContext map[string]string) (string, error) {
	name, ok := volumeContext[attrNotifyEmptyDir]
	if !ok {
		return "", nil
	}
	if errs := validation.IsDNS1123Label(name); len(errs) > 0 {
		return "", fmt.Errorf("invalid %s %q: %s", attrNotifyEmptyDir, name, strings.Join(errs, "; "))
	}
	return name, nil
}

// emptyDirPath maps <root>/pods/<uid>/volumes/kubernetes.io~csi/<vol>/mount to the pod's emptyDir named name.
func emptyDirPath(targetPath, name string) (string, error) {
	if !filepath.IsAbs(targetPath) || filepath.Clean(targetPath) != targetPath {
		return "", fmt.Errorf("target path %q is not a clean absolute path", targetPath)
	}
	volDir := filepath.Dir(targetPath)
	csiDir := filepath.Dir(volDir)
	volumesDir := filepath.Dir(csiDir)
	podDir := filepath.Dir(volumesDir)
	podsDir := filepath.Dir(podDir)
	if filepath.Base(targetPath) != "mount" ||
		volDir == csiDir ||
		filepath.Base(csiDir) != "kubernetes.io~csi" ||
		filepath.Base(volumesDir) != "volumes" ||
		podDir == podsDir ||
		filepath.Base(podsDir) != "pods" {
		return "", fmt.Errorf("target path %q does not match <root>/pods/<uid>/volumes/kubernetes.io~csi/<volume>/mount", targetPath)
	}
	return filepath.Join(volumesDir, "kubernetes.io~empty-dir", name), nil
}

// touchSymlinks sets the timestamps of the symlinks directly inside dir without following them.
func touchSymlinks(dir string, now time.Time) (int, error) {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return 0, fmt.Errorf("opening %s: %w", dir, err)
	}
	f := os.NewFile(uintptr(fd), dir)
	defer f.Close()

	names, err := f.Readdirnames(notifyEmptyDirMaxEntries)
	if err != nil && !errors.Is(err, io.EOF) {
		return 0, fmt.Errorf("reading %s: %w", dir, err)
	}

	ts := unix.NsecToTimespec(now.UnixNano())
	times := []unix.Timespec{ts, ts}
	touched := 0
	var errs []error
	for _, name := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if !errors.Is(err, unix.ENOENT) {
				errs = append(errs, fmt.Errorf("stat %s: %w", name, err))
			}
			continue
		}
		if st.Mode&unix.S_IFMT != unix.S_IFLNK {
			continue
		}
		// A swap after Fstatat only touches the new entry itself, never a link target.
		if err := unix.UtimesNanoAt(fd, name, times, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if !errors.Is(err, unix.ENOENT) {
				errs = append(errs, fmt.Errorf("touch %s: %w", name, err))
			}
			continue
		}
		touched++
	}
	return touched, errors.Join(errs...)
}

// notifyEmptyDir touches the symlinks in the emptyDir named by attrNotifyEmptyDir; it never fails the caller.
func notifyEmptyDir(log logr.Logger, meta metadata.Metadata) {
	name, err := parseNotifyEmptyDir(meta.VolumeContext)
	if err != nil {
		log.Info("skipping emptyDir notify", "volumeID", meta.VolumeID, "reason", err.Error())
		return
	}
	if name == "" {
		return
	}
	dir, err := emptyDirPath(meta.TargetPath, name)
	if err != nil {
		log.Info("skipping emptyDir notify", "volumeID", meta.VolumeID, "reason", err.Error())
		return
	}
	touched, err := touchSymlinks(dir, time.Now())
	if err != nil {
		log.Info("emptyDir notify failed", "volumeID", meta.VolumeID, "dir", dir, "touched", touched, "error", err.Error())
		return
	}
	log.V(1).Info("notified emptyDir symlinks", "volumeID", meta.VolumeID, "dir", dir, "touched", touched)
}

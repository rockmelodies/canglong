package workspace

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	maxArchiveFiles = 20000
	maxArchiveBytes = int64(2 << 30)
)

// StartUpload extracts an uploaded archive into an isolated workspace.
func (m *Manager) StartUpload(name, archivePath string) (Workspace, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "上传源码"
	}
	ws, err := m.Create(Workspace{Name: name, SourceType: "upload", Status: StatusExtracting})
	if err != nil {
		return Workspace{}, err
	}
	m.publishWorkspace(ws.ID)
	go m.extractUpload(ws, archivePath)
	return ws, nil
}

func (m *Manager) extractUpload(ws Workspace, archivePath string) {
	defer os.Remove(archivePath)
	fail := func(err error) {
		_, _ = m.Update(ws.ID, func(w *Workspace) {
			w.Status = StatusError
			w.Error = truncate(err.Error(), 500)
			w.Progress = 100
		})
		m.publishWorkspace(ws.ID)
	}
	if err := ExtractArchive(archivePath, ws.Path); err != nil {
		fail(err)
		return
	}
	_ = os.Remove(archivePath)
	_, _ = m.Update(ws.ID, func(w *Workspace) { w.Progress = 70 })
	m.publishWorkspace(ws.ID)
	inspection, err := Inspect(ws.Path)
	if err != nil {
		fail(err)
		return
	}
	status := StatusReady
	if !inspection.Profile.Supported {
		status = StatusUnsupported
	}
	_, _ = m.Update(ws.ID, func(w *Workspace) {
		w.Profile = inspection.Profile
		w.Status = status
		w.Progress = 100
		if !inspection.Profile.Supported {
			w.Error = inspection.Profile.Reason
		}
	})
	m.publishWorkspace(ws.ID)
}

// ExtractArchive extracts zip, tar or tar.gz into dest with Zip Slip and
// symlink protection plus file/size quotas.
func ExtractArchive(src, dest string) error {
	lower := strings.ToLower(src)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return extractZip(src, dest)
	case strings.HasSuffix(lower, ".tar.gz"), strings.HasSuffix(lower, ".tgz"):
		return extractTarGz(src, dest, true)
	case strings.HasSuffix(lower, ".tar"):
		return extractTarGz(src, dest, false)
	default:
		return errors.New("只支持 .zip、.tar、.tar.gz 或 .tgz 上传")
	}
}

func extractZip(src, dest string) error {
	r, err := zip.OpenReader(src)
	if err != nil {
		return errors.New("压缩包无法读取")
	}
	defer r.Close()
	return extractEntries(dest, len(r.File), func(yield func(name string, mode os.FileMode, size int64, open func() (io.ReadCloser, error)) error) error {
		for _, f := range r.File {
			file := f
			if err := yield(file.Name, file.Mode(), int64(file.UncompressedSize64), file.Open); err != nil {
				return err
			}
		}
		return nil
	})
}

func extractTarGz(src, dest string, gz bool) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	var reader io.Reader = f
	if gz {
		gzr, err := gzip.NewReader(f)
		if err != nil {
			return errors.New("压缩包无法读取")
		}
		defer gzr.Close()
		reader = gzr
	}
	tr := tar.NewReader(reader)
	var entries int
	return extractEntries(dest, maxArchiveFiles, func(yield func(name string, mode os.FileMode, size int64, open func() (io.ReadCloser, error)) error) error {
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
			entries++
			if entries > maxArchiveFiles {
				return errors.New("压缩包条目过多")
			}
			mode := hdr.FileInfo().Mode()
			if err := yield(hdr.Name, mode, hdr.Size, func() (io.ReadCloser, error) {
				return io.NopCloser(io.LimitReader(tr, hdr.Size)), nil
			}); err != nil {
				return err
			}
		}
	})
}

type archiveEntryFunc func(name string, mode os.FileMode, size int64, open func() (io.ReadCloser, error)) error
type archiveWalker func(archiveEntryFunc) error

func extractEntries(dest string, declared int, walk archiveWalker) error {
	if declared > maxArchiveFiles {
		return errors.New("压缩包条目过多")
	}
	var files int
	var total int64
	return walk(func(name string, mode os.FileMode, size int64, open func() (io.ReadCloser, error)) error {
		if mode&os.ModeSymlink != 0 {
			return errors.New("压缩包不能包含符号链接")
		}
		target, err := safeArchivePath(dest, name)
		if err != nil {
			return err
		}
		if mode.IsDir() || strings.HasSuffix(name, "/") {
			return os.MkdirAll(target, 0o755)
		}
		files++
		if files > maxArchiveFiles {
			return errors.New("压缩包条目过多")
		}
		if size < 0 || total+size > maxArchiveBytes {
			return errors.New("压缩包超过解压配额")
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		rc, err := open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
		if err != nil {
			_ = rc.Close()
			return err
		}
		n, copyErr := io.CopyN(out, rc, size)
		_ = rc.Close()
		closeErr := out.Close()
		total += n
		if copyErr != nil && copyErr != io.EOF {
			return copyErr
		}
		return closeErr
	})
}

func safeArchivePath(dest, name string) (string, error) {
	name = strings.ReplaceAll(name, "\\", "/")
	name = strings.TrimPrefix(name, "/")
	clean := path.Clean(name)
	if clean == "." || clean == "" {
		return dest, nil
	}
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.Contains(clean, "/../") {
		return "", errors.New("压缩包包含路径穿越")
	}
	if filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" {
		return "", errors.New("压缩包包含绝对路径")
	}
	target := filepath.Join(dest, filepath.FromSlash(clean))
	rel, err := filepath.Rel(dest, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", errors.New("压缩包包含路径穿越")
	}
	return target, nil
}

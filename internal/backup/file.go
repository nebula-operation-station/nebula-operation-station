// SPDX-License-Identifier: AGPL-3.0-or-later

package backup

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
)

// maxInline is the largest file kept in memory when a spool directory is
// given; larger files (the databases) go to disk.
const maxInline = 1 << 20

// File is one file of a backup. Its content is Data, or, for a file made by
// FileFrom or a Receiver, an open file on disk.
type File struct {
	Path string
	Mode uint32
	Data []byte

	disk *os.File
	size int64
}

// FileFrom returns a backup file whose content is read from f, which must
// be a regular file that does not change any more. f may already be
// unlinked. The File owns f: Close closes it.
func FileFrom(path string, mode uint32, f *os.File) (File, error) {
	fi, err := f.Stat()
	if err != nil {
		return File{}, err
	}
	if !fi.Mode().IsRegular() {
		return File{}, fmt.Errorf("backup: %s is not a regular file", path)
	}
	return File{Path: path, Mode: mode, disk: f, size: fi.Size()}, nil
}

// Size is the length of the content in bytes.
func (f File) Size() int64 {
	if f.disk != nil {
		return f.size
	}
	return int64(len(f.Data))
}

// Reader reads the content from the start; every call is independent.
func (f File) Reader() io.Reader {
	if f.disk != nil {
		return io.NewSectionReader(f.disk, 0, f.size)
	}
	return bytes.NewReader(f.Data)
}

// Close releases the file on disk, if there is one.
func (f File) Close() error {
	if f.disk != nil {
		return f.disk.Close()
	}
	return nil
}

// CloseAll closes every file.
func CloseAll(files []File) {
	for _, f := range files {
		_ = f.Close()
	}
}

// copyTo writes the content to w and fails if it is not Size bytes long.
func (f File) copyTo(w io.Writer) error {
	n, err := io.Copy(w, f.Reader())
	if err != nil {
		return fmt.Errorf("backup: %s: %w", f.Path, err)
	}
	if n != f.Size() {
		return fmt.Errorf("backup: %s is truncated", f.Path)
	}
	return nil
}

// Receiver collects the content of one file of a known size.
type Receiver struct {
	path string
	mode uint32
	size int64
	n    int64
	buf  bytes.Buffer
	disk *os.File
}

// NewReceiver starts a file of size bytes. A file larger than 1 MiB goes to
// an unlinked file in dir, which disappears when it is closed or the
// process ends; with dir "" everything stays in memory.
func NewReceiver(dir, path string, mode uint32, size int64) (*Receiver, error) {
	if size < 0 || size > MaxFileSize {
		return nil, fmt.Errorf("backup: %s has %d bytes, more than a backup holds", path, size)
	}
	r := &Receiver{path: path, mode: mode, size: size}
	if dir == "" || size <= maxInline {
		return r, nil
	}
	f, err := os.CreateTemp(dir, ".nebula-backup-") // mode 0600
	if err != nil {
		return nil, err
	}
	if err := os.Remove(f.Name()); err != nil {
		f.Close()
		return nil, err
	}
	r.disk = f
	return r, nil
}

// Write adds data and refuses more than the announced size.
func (r *Receiver) Write(b []byte) (int, error) {
	if int64(len(b)) > r.size-r.n {
		return 0, fmt.Errorf("backup: %s is longer than announced", r.path)
	}
	var n int
	var err error
	if r.disk != nil {
		n, err = r.disk.Write(b)
	} else {
		n, err = r.buf.Write(b)
	}
	r.n += int64(n)
	return n, err
}

// Complete reports whether all announced bytes have arrived.
func (r *Receiver) Complete() bool { return r.n == r.size }

// File returns the finished file, which then owns the data on disk.
func (r *Receiver) File() (File, error) {
	if !r.Complete() {
		return File{}, errors.Join(fmt.Errorf("backup: %s is truncated", r.path), r.Close())
	}
	return File{Path: r.path, Mode: r.mode, Data: r.buf.Bytes(), disk: r.disk, size: r.size}, nil
}

// Close drops an unfinished file.
func (r *Receiver) Close() error {
	if r.disk != nil {
		return r.disk.Close()
	}
	return nil
}

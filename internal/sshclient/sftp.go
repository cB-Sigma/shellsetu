package sshclient

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const (
	// DownloadChunk is the largest chunk a download yields. The SFTP library splits one such read into 32 KiB
	// requests that it sends together, so a chunk costs one round trip, not eight.
	DownloadChunk = 256 << 10
	// maxKnownSizes bounds the sizes remembered from listings; past it the memory starts over.
	maxKnownSizes = 20000
	// downloadAhead is how many chunks are read before the consumer asks: enough to keep the server busy while the
	// consumer handles a chunk, small enough that a stalled consumer holds well under 1 MiB.
	downloadAhead = 2
)

// FileEntry is the FileEntry of the contract.
type FileEntry struct {
	Name string
	Path string
	// Kind is "file", "directory", "symlink" or "other".
	Kind string
	// LinkTarget and LinkIsDirectory describe a symlink; LinkTarget is empty when it can't be read.
	LinkTarget      string
	LinkIsDirectory bool
	Size            int64
	// Mode is the Unix permission bits including setuid, setgid and sticky (at most 0o7777).
	Mode     uint32
	ModeText string
	Modified int64
	UID      uint32
	GID      uint32
}

// SFTP is the SFTPClient of the contract, on the connection's own SSH client.
type SFTP struct {
	conn   *Conn
	client *sftp.Client
	// ctx ends when the client is closed, which stops its transfers.
	ctx    context.Context
	cancel context.CancelFunc

	// sizes remembers the size of every file List and Stat have reported, by absolute path. See KnownSize.
	sizesMu sync.Mutex
	sizes   map[string]int64
}

// KnownSize is the size name had when it was last listed or stat'ed, if it was. The browser's download() has to state
// a size before it can ask the server, and the file browser has always just listed the file.
func (s *SFTP) KnownSize(name string) (int64, bool) {
	s.sizesMu.Lock()
	defer s.sizesMu.Unlock()
	size, known := s.sizes[path.Clean(name)]
	return size, known
}

func (s *SFTP) remember(entries ...FileEntry) {
	s.sizesMu.Lock()
	defer s.sizesMu.Unlock()
	if len(s.sizes)+len(entries) > maxKnownSizes {
		clear(s.sizes)
	}
	for _, entry := range entries {
		if entry.Kind == "file" {
			s.sizes[entry.Path] = entry.Size
		}
	}
}

// SFTP opens the sftp subsystem on this connection, once; later calls return the same client until it is closed.
func (c *Conn) SFTP() (*SFTP, *Error) {
	c.sftpMu.Lock()
	defer c.sftpMu.Unlock()
	if c.sftp != nil {
		return c.sftp, nil
	}
	client := c.sshClient()
	if client == nil || !c.ready.Load() || c.ctx.Err() != nil {
		return nil, newError(CodeError, "SFTP needs a connected session")
	}
	if err := c.openSFTP(client); err != nil {
		return nil, newError(CodeSFTPFailed, "the server did not start SFTP: %s", err)
	}
	return c.sftp, nil
}

// startSFTP opens SFTP while connecting: the last step of a connection without a shell.
func (c *Conn) startSFTP(client *ssh.Client) error {
	c.sftpMu.Lock()
	defer c.sftpMu.Unlock()
	return c.openSFTP(client)
}

// openSFTP starts the sftp subsystem on client and keeps it as the connection's SFTP. The caller holds sftpMu.
func (c *Conn) openSFTP(client *ssh.Client) error {
	// Concurrent reads and writes send up to 64 requests of 32 KiB at once per file: fast over a slow round trip,
	// and never more than 2 MiB in flight.
	sftpClient, err := sftp.NewClient(client, sftp.UseConcurrentReads(true), sftp.UseConcurrentWrites(true))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(c.ctx)
	c.sftp = &SFTP{conn: c, client: sftpClient, ctx: ctx, cancel: cancel, sizes: make(map[string]int64)}
	return nil
}

// Close ends the SFTP subsystem (not the connection). A later Conn.SFTP opens a new one.
func (s *SFTP) Close() {
	s.conn.sftpMu.Lock()
	if s.conn.sftp == s {
		s.conn.sftp = nil
	}
	s.conn.sftpMu.Unlock()
	s.shutdown()
}

func (s *SFTP) shutdown() {
	s.cancel()
	_ = s.client.Close()
}

// Home is the directory SFTP starts in.
func (s *SFTP) Home() (string, *Error) {
	home, err := s.client.Getwd()
	return home, s.failure(err)
}

// RealPath resolves "..", a leading "~" and symlinks to an absolute path.
func (s *SFTP) RealPath(name string) (string, *Error) {
	if name == "~" || strings.HasPrefix(name, "~/") {
		home, err := s.client.Getwd()
		if err != nil {
			return "", s.failure(err)
		}
		name = path.Join(home, name[1:])
	}
	resolved, err := s.client.RealPath(name)
	return resolved, s.failure(err)
}

// absolute makes name absolute without resolving symlinks, so an entry keeps the path it was asked by.
func (s *SFTP) absolute(name string) (string, error) {
	if path.IsAbs(name) {
		return path.Clean(name), nil
	}
	home, err := s.client.Getwd()
	if err != nil {
		return "", err
	}
	return path.Join(home, name), nil
}

// List returns the entries of a directory, unsorted, without "." and "..".
func (s *SFTP) List(dir string) ([]FileEntry, *Error) {
	dir, err := s.absolute(dir)
	if err != nil {
		return nil, s.failure(err)
	}
	infos, err := s.client.ReadDirContext(s.ctx, dir)
	if err != nil {
		return nil, s.failure(err)
	}
	entries := make([]FileEntry, len(infos))
	var links sync.WaitGroup
	for i, info := range infos {
		entries[i] = entryOf(path.Join(dir, info.Name()), info)
		if entries[i].Kind == "symlink" {
			// The requests go out together; a directory full of links costs about one round trip.
			links.Go(func() { s.resolveLink(&entries[i]) })
		}
	}
	links.Wait()
	s.remember(entries...)
	return entries, nil
}

// Stat describes one path. A symlink is described as the link, with what it points at.
func (s *SFTP) Stat(name string) (FileEntry, *Error) {
	name, err := s.absolute(name)
	if err != nil {
		return FileEntry{}, s.failure(err)
	}
	info, err := s.client.Lstat(name)
	if err != nil {
		return FileEntry{}, s.failure(err)
	}
	entry := entryOf(name, info)
	if entry.Kind == "symlink" {
		s.resolveLink(&entry)
	}
	s.remember(entry)
	return entry, nil
}

// resolveLink fills in a symlink's target. A broken or unreadable link just stays without one.
func (s *SFTP) resolveLink(entry *FileEntry) {
	if target, err := s.client.ReadLink(entry.Path); err == nil {
		entry.LinkTarget = target
	}
	if target, err := s.client.Stat(entry.Path); err == nil {
		entry.LinkIsDirectory = target.IsDir()
	}
}

func entryOf(fullPath string, info os.FileInfo) FileEntry {
	entry := FileEntry{
		Name:     path.Base(fullPath),
		Path:     fullPath,
		Kind:     kindOf(info.Mode()),
		Size:     info.Size(),
		Mode:     unixPermissions(info.Mode()),
		ModeText: ModeText(info.Mode()),
		Modified: info.ModTime().Unix(),
	}
	if stat, ok := info.Sys().(*sftp.FileStat); ok {
		entry.UID, entry.GID = stat.UID, stat.GID
	}
	return entry
}

func kindOf(mode os.FileMode) string {
	switch {
	case mode&os.ModeSymlink != 0:
		return "symlink"
	case mode.IsDir():
		return "directory"
	case mode.IsRegular():
		return "file"
	default:
		return "other"
	}
}

// unixPermissions returns the classic 12 bits (0o7777) from Go's file mode, which keeps setuid, setgid and sticky
// elsewhere.
func unixPermissions(mode os.FileMode) uint32 {
	bits := uint32(mode.Perm())
	if mode&os.ModeSetuid != 0 {
		bits |= 0o4000
	}
	if mode&os.ModeSetgid != 0 {
		bits |= 0o2000
	}
	if mode&os.ModeSticky != 0 {
		bits |= 0o1000
	}
	return bits
}

// goMode is the reverse of unixPermissions, for chmod.
func goMode(bits uint32) os.FileMode {
	mode := os.FileMode(bits & 0o777)
	if bits&0o4000 != 0 {
		mode |= os.ModeSetuid
	}
	if bits&0o2000 != 0 {
		mode |= os.ModeSetgid
	}
	if bits&0o1000 != 0 {
		mode |= os.ModeSticky
	}
	return mode
}

// ModeText renders a mode the way ls -l does, e.g. "-rw-r--r--", "drwxr-xr-x", "lrwxrwxrwx", "-rwsr-xr-x".
func ModeText(mode os.FileMode) string {
	kind := byte('?')
	switch {
	case mode.IsRegular():
		kind = '-'
	case mode.IsDir():
		kind = 'd'
	case mode&os.ModeSymlink != 0:
		kind = 'l'
	case mode&os.ModeNamedPipe != 0:
		kind = 'p'
	case mode&os.ModeSocket != 0:
		kind = 's'
	case mode&os.ModeCharDevice != 0:
		kind = 'c'
	case mode&os.ModeDevice != 0:
		kind = 'b'
	}
	text := []byte{kind, '-', '-', '-', '-', '-', '-', '-', '-', '-'}
	for i, letter := range "rwxrwxrwx" {
		if mode&(1<<(8-i)) != 0 {
			text[1+i] = byte(letter)
		}
	}
	// setuid, setgid and sticky replace the execute letter: lower case when execute is set too, upper case when not.
	special := func(position int, set bool, with, without byte) {
		if !set {
			return
		}
		if text[position] == 'x' {
			text[position] = with
		} else {
			text[position] = without
		}
	}
	special(3, mode&os.ModeSetuid != 0, 's', 'S')
	special(6, mode&os.ModeSetgid != 0, 's', 'S')
	special(9, mode&os.ModeSticky != 0, 't', 'T')
	return string(text)
}

// Mkdir creates one directory.
func (s *SFTP) Mkdir(name string) *Error { return s.failure(s.client.Mkdir(name)) }

// Rename moves a file or directory; it fails when the destination exists.
func (s *SFTP) Rename(from, to string) *Error { return s.failure(s.client.Rename(from, to)) }

// Remove deletes a file, a symlink (never what it points at) or an empty directory; with recursive, a directory and
// everything in it.
func (s *SFTP) Remove(name string, recursive bool) *Error {
	if recursive {
		return s.failure(s.client.RemoveAll(name))
	}
	return s.failure(s.client.Remove(name))
}

// Chmod sets the permission bits (0o7777).
func (s *SFTP) Chmod(name string, mode uint32) *Error {
	return s.failure(s.client.Chmod(name, goMode(mode)))
}

// Read returns at most maxBytes from the start of a file, its full size, and whether the file is longer.
func (s *SFTP) Read(name string, maxBytes int) (data []byte, truncated bool, size int64, failure *Error) {
	file, err := s.client.Open(name)
	if err != nil {
		return nil, false, 0, s.failure(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, false, 0, s.failure(err)
	}
	size = info.Size()
	// Read to the limit rather than to the reported size: files such as /proc entries report 0.
	data, err = io.ReadAll(io.LimitReader(file, int64(max(maxBytes, 0))))
	if err != nil {
		return nil, false, 0, s.failure(err)
	}
	if int64(len(data)) < size {
		return data, true, size, nil
	}
	// At the limit with no larger reported size: one more byte tells whether there is more.
	if len(data) == maxBytes {
		n, _ := file.Read(make([]byte, 1))
		truncated = n > 0
	}
	return data, truncated, max(size, int64(len(data))), nil
}

// Write replaces a file with data.
func (s *SFTP) Write(name string, data []byte) *Error {
	return s.writeFile(name, data, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
}

// Create writes data to a new file, and fails (with the server's words) when name already exists: the server
// decides, in one request, so nothing that appeared meanwhile is replaced.
func (s *SFTP) Create(name string, data []byte) *Error {
	return s.writeFile(name, data, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
}

func (s *SFTP) writeFile(name string, data []byte, flags int) *Error {
	file, err := s.client.OpenFile(name, flags)
	if err != nil {
		return s.failure(err)
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return s.failure(err)
	}
	return s.failure(file.Close())
}

// Download is one file being read from the server, a chunk at a time.
type Download struct {
	// Size is the file's size when the download started.
	Size   int64
	chunks chan []byte
	// err is why chunks was closed; nil means the end of the file. Written before the close.
	err    error
	owner  *SFTP
	cancel context.CancelFunc
}

// Download opens a file for reading. Chunks are read slightly ahead of Next, never more than downloadAhead of them.
func (s *SFTP) Download(name string) (*Download, *Error) {
	file, err := s.client.Open(name)
	if err != nil {
		return nil, s.failure(err)
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, s.failure(err)
	}
	if info.IsDir() {
		_ = file.Close()
		return nil, newError(CodeSFTPFailed, "%s is a directory", name)
	}
	ctx, cancel := context.WithCancel(s.ctx)
	download := &Download{Size: info.Size(), chunks: make(chan []byte, downloadAhead), owner: s, cancel: cancel}
	go download.read(ctx, file)
	return download, nil
}

// read fills chunks from the file until it ends, fails or the download is cancelled, then closes both.
func (d *Download) read(ctx context.Context, file io.ReadCloser) {
	defer file.Close()
	defer close(d.chunks)
	for {
		chunk := make([]byte, DownloadChunk)
		n, err := io.ReadFull(file, chunk)
		if n > 0 && !d.queue(ctx, chunk[:n]) {
			return
		}
		if err != nil {
			d.err = readFailure(err)
			return
		}
		if ctx.Err() != nil {
			d.err = ctx.Err()
			return
		}
	}
}

// queue hands a chunk to Next. It reports false, with the reason in err, when the download was cancelled first.
func (d *Download) queue(ctx context.Context, chunk []byte) bool {
	select {
	case d.chunks <- chunk:
		return true
	case <-ctx.Done():
		d.err = ctx.Err()
		return false
	}
}

// readFailure is what a failed read means for a download: nothing at the end of the file, the error otherwise.
func readFailure(err error) error {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return nil
	}
	return err
}

// Next returns the next chunk (at most DownloadChunk bytes), or io.EOF after the last one. Any other error is an
// *Error.
func (d *Download) Next() ([]byte, error) {
	chunk, ok := <-d.chunks
	if ok {
		return chunk, nil
	}
	if d.err == nil {
		return nil, io.EOF
	}
	return nil, d.owner.failure(d.err)
}

// Cancel stops the download; Next then fails with code "cancelled".
func (d *Download) Cancel() { d.cancel() }

// Upload writes source to name on the server, replacing what is there. It reads from source only as fast as the server
// accepts: at most 64 requests of 32 KiB are unanswered at a time. size is the expected length (below 0 when unknown)
// and only tunes the pace. Cancelling ctx stops the upload at source's next read; what was written stays.
func (s *SFTP) Upload(ctx context.Context, name string, source io.Reader, size int64) *Error {
	file, err := s.client.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return s.failure(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()

	_, err = file.ReadFrom(&uploadSource{ctx: ctx, source: source, size: size})
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	return s.failure(err)
}

// uploadSource stops at cancellation and tells the SFTP library the size, which is how it decides to send requests
// concurrently.
type uploadSource struct {
	ctx    context.Context
	source io.Reader
	size   int64
}

func (u *uploadSource) Read(p []byte) (int, error) {
	if err := u.ctx.Err(); err != nil {
		return 0, err
	}
	return u.source.Read(p)
}

// Size is read by sftp.File.ReadFrom.
func (u *uploadSource) Size() int64 { return u.size }

// failure turns an SFTP error into the contract's: cancelled, connection_lost when the connection is gone, otherwise
// sftp_failed with the server's reason in plain words.
func (s *SFTP) failure(err error) *Error {
	if err == nil {
		return nil
	}
	var typed *Error
	var status *sftp.StatusError
	switch {
	case errors.As(err, &typed):
		return typed
	case errors.Is(err, context.Canceled) && s.conn.ctx.Err() == nil:
		return newError(CodeCancelled, "cancelled")
	case s.conn.ctx.Err() != nil, errors.Is(err, sftp.ErrSSHFxConnectionLost):
		return newError(CodeConnectionLost, "the connection ended during the SFTP request")
	case errors.Is(err, os.ErrNotExist):
		return newError(CodeSFTPFailed, "no such file or directory")
	case errors.Is(err, os.ErrPermission):
		return newError(CodeSFTPFailed, "permission denied")
	case errors.As(err, &status):
		return newError(CodeSFTPFailed, "%s", statusMessage(status))
	default:
		return newError(CodeSFTPFailed, "%s", err)
	}
}

// statusMessage is the server's own words for a failed request, or the status code's name when it sent none. The
// library exposes the text only inside Error(), formatted as: sftp: "<message>" (<code>).
func statusMessage(status *sftp.StatusError) string {
	quoted, err := strconv.QuotedPrefix(strings.TrimPrefix(status.Error(), "sftp: "))
	if err == nil {
		if message, err := strconv.Unquote(quoted); err == nil && strings.TrimSpace(message) != "" {
			return strings.TrimSpace(message)
		}
	}
	return status.FxCode().Error()
}

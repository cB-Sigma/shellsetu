//go:build js && wasm

package main

import (
	"context"
	"io"
	"sync"
	"syscall/js"
	"time"

	"github.com/cb-sigma/shellsetu/internal/sshclient"
)

// progressEvery limits how often an upload reports progress: file streams can arrive in thousands of small chunks.
const progressEvery = 50 * time.Millisecond

// sftpObject is the SFTPClient of the contract for one SFTP client. Its functions live as long as the page: the
// caller may keep the object.
func sftpObject(files *sshclient.SFTP) js.Value {
	client := object.New()
	method := func(name string, work func(args []js.Value) (any, *sshclient.Error)) {
		client.Set(name, exported("sftp."+name, func(args []js.Value) any {
			return promise(func() (any, *sshclient.Error) { return work(args) })
		}))
	}
	method("home", func([]js.Value) (any, *sshclient.Error) { return files.Home() })
	method("realpath", func(args []js.Value) (any, *sshclient.Error) { return files.RealPath(text(argument(args, 0))) })
	method("list", func(args []js.Value) (any, *sshclient.Error) {
		entries, failure := files.List(text(argument(args, 0)))
		if failure != nil {
			return nil, failure
		}
		list := array.New(len(entries))
		for i, entry := range entries {
			list.SetIndex(i, entryValue(entry))
		}
		return list, nil
	})
	method("stat", func(args []js.Value) (any, *sshclient.Error) {
		entry, failure := files.Stat(text(argument(args, 0)))
		if failure != nil {
			return nil, failure
		}
		return entryValue(entry), nil
	})
	method("mkdir", func(args []js.Value) (any, *sshclient.Error) { return nil, files.Mkdir(text(argument(args, 0))) })
	method("rename", func(args []js.Value) (any, *sshclient.Error) {
		return nil, files.Rename(text(argument(args, 0)), text(argument(args, 1)))
	})
	method("remove", func(args []js.Value) (any, *sshclient.Error) {
		return nil, files.Remove(text(argument(args, 0)), argument(args, 1).Truthy())
	})
	method("chmod", func(args []js.Value) (any, *sshclient.Error) {
		return nil, files.Chmod(text(argument(args, 0)), uint32(integer(argument(args, 1))))
	})
	method("read", func(args []js.Value) (any, *sshclient.Error) {
		data, truncated, size, failure := files.Read(text(argument(args, 0)), integer(argument(args, 1)))
		if failure != nil {
			return nil, failure
		}
		result := object.New()
		result.Set("data", bytesToJS(data))
		result.Set("truncated", truncated)
		result.Set("size", float64(size))
		return result, nil
	})
	method("write", func(args []js.Value) (any, *sshclient.Error) {
		return nil, files.Write(text(argument(args, 0)), bytesFromJS(argument(args, 1)))
	})
	client.Set("download", exported("sftp.download", func(args []js.Value) any {
		return download(files, text(argument(args, 0)), argument(args, 1))
	}))
	client.Set("upload", exported("sftp.upload", func(args []js.Value) any {
		return upload(files, text(argument(args, 0)), argument(args, 1), int64(number(argument(args, 2))), argument(args, 3))
	}))
	client.Set("close", exported("sftp.close", func([]js.Value) any {
		// Closing waits for the server's answer to nothing, but takes a lock a transfer may hold briefly.
		go files.Close()
		return nil
	}))
	return client
}

func entryValue(entry sshclient.FileEntry) js.Value {
	value := object.New()
	value.Set("name", entry.Name)
	value.Set("path", entry.Path)
	value.Set("kind", entry.Kind)
	if entry.Kind == "symlink" {
		if entry.LinkTarget != "" {
			value.Set("linkTarget", entry.LinkTarget)
		}
		value.Set("linkIsDirectory", entry.LinkIsDirectory)
	}
	value.Set("size", float64(entry.Size))
	value.Set("mode", float64(entry.Mode))
	value.Set("modeText", entry.ModeText)
	value.Set("modified", float64(entry.Modified))
	value.Set("uid", float64(entry.UID))
	value.Set("gid", float64(entry.GID))
	return value
}

// reportProgress calls onProgress({transferred, total}) if the caller gave one. total is left out when unknown.
func reportProgress(onProgress js.Value, transferred, total int64) {
	if onProgress.Type() != js.TypeFunction {
		return
	}
	progress := object.New()
	progress.Set("transferred", float64(transferred))
	if total >= 0 {
		progress.Set("total", float64(total))
	}
	guard("onProgress", func() { onProgress.Invoke(progress) })
}

var cancelled = &sshclient.Error{Code: sshclient.CodeCancelled, Message: "cancelled"}

// download is SFTPClient.download. The returned ReadableStream is pull-based: a chunk (at most 256 KiB) is handed
// over only when the consumer asks, with two more read ahead, so a slow consumer slows the server down instead of
// filling the tab's memory.
//
// The object is returned at once, before the server can be asked how long the file is. `size` is therefore the size
// the file had when it was last listed or stat'ed through this client (the file browser has always just listed it),
// or 0 when it never was; either way it is set to the real size on the same object when the file has been opened,
// which is before the stream yields its first chunk. Progress reports always carry the real total.
func download(files *sshclient.SFTP, name string, onProgress js.Value) js.Value {
	result := object.New()
	known, _ := files.KnownSize(name)
	result.Set("size", float64(known))
	done, settleDone := newPromise()
	result.Set("done", done)

	stream := &downloadStream{onProgress: onProgress, opened: make(chan struct{}), settleDone: settleDone}
	source := object.New()
	go func() {
		stream.transfer, stream.failure = files.Download(name)
		if stream.transfer != nil {
			result.Set("size", float64(stream.transfer.Size))
		}
		close(stream.opened)
	}()
	callback := func(name string, function func(args []js.Value) any) {
		wrapped := exported("download."+name, function)
		stream.release = append(stream.release, wrapped)
		source.Set(name, wrapped)
	}
	callback("start", func(args []js.Value) any {
		stream.controller = argument(args, 0)
		return nil
	})
	// The stream calls pull when it wants a chunk and not again until the returned promise resolves.
	callback("pull", func([]js.Value) any {
		return promise(func() (any, *sshclient.Error) {
			stream.pull()
			return nil, nil
		})
	})
	// The consumer cancelled the stream (closed the save dialog, aborted the fetch).
	callback("cancel", func([]js.Value) any {
		go stream.finish(cancelled)
		return nil
	})
	result.Set("stream", js.Global().Get("ReadableStream").New(source))
	// Transfer.cancel may be called at any later time, so it is not released.
	result.Set("cancel", exported("download.cancel", func([]js.Value) any {
		go stream.finish(cancelled)
		return nil
	}))
	return result
}

// downloadStream is one download: the transfer, and the ReadableStream that hands its chunks to the page.
type downloadStream struct {
	onProgress js.Value
	// transfer and failure are the result of opening the file; opened is closed once they are set.
	transfer *sshclient.Download
	failure  *sshclient.Error
	opened   chan struct{}
	// controller is the stream's, set by start() during construction.
	controller  js.Value
	release     []js.Func
	finishing   sync.Once
	settleDone  func(value any, failure *sshclient.Error)
	transferred int64
}

// finish ends the transfer once: stops the reader, fails the stream unless it ended normally (a no-op on a stream
// that is already closed or cancelled), settles `done` and frees the stream's callbacks.
func (d *downloadStream) finish(reason *sshclient.Error) {
	d.finishing.Do(func() {
		<-d.opened
		if d.transfer != nil {
			d.transfer.Cancel()
		}
		// Throws when the consumer has cancelled or the stream already failed: nothing left to tell it.
		attempt(func() {
			if reason == nil {
				d.controller.Call("close")
			} else {
				d.controller.Call("error", errorValue(reason))
			}
		})
		d.settleDone(nil, reason)
		for _, function := range d.release {
			function.Release()
		}
	})
}

// pull hands the stream its next chunk, or ends it.
func (d *downloadStream) pull() {
	<-d.opened
	if d.failure != nil {
		d.finish(d.failure)
		return
	}
	chunk, err := d.transfer.Next()
	switch {
	case err == io.EOF:
		d.finish(nil)
	case err != nil:
		d.finish(sshclient.AsError(err))
	default:
		// Throws only when the stream was cancelled while this chunk was being read (finish handles that); it is the
		// ordinary end of a cancelled download, not something to report in the console.
		attempt(func() { d.controller.Call("enqueue", bytesToJS(chunk)) })
		d.transferred += int64(len(chunk))
		reportProgress(d.onProgress, d.transferred, d.transfer.Size)
	}
}

// upload is SFTPClient.upload: it reads from the caller's ReadableStream only as fast as the server accepts.
func upload(files *sshclient.SFTP, name string, stream js.Value, size int64, onProgress js.Value) js.Value {
	result := object.New()
	done, settleDone := newPromise()
	result.Set("done", done)
	ctx, cancel := context.WithCancel(context.Background())
	// Transfer.cancel may be called at any later time, so it is not released.
	result.Set("cancel", exported("upload.cancel", func([]js.Value) any {
		cancel()
		return nil
	}))

	var reader js.Value
	if !guard("upload", func() { reader = stream.Call("getReader") }) {
		cancel()
		settleDone(nil, &sshclient.Error{Code: sshclient.CodeError, Message: "the upload source is not a readable stream, or is already being read"})
		return result
	}
	// A pending read() must not hold up a cancel: cancelling the reader ends it. The promise is awaited (and its
	// outcome ignored) so a failing source doesn't show up as an unhandled rejection.
	stopReading := sync.OnceFunc(func() {
		guard("upload", func() { _, _ = await(reader.Call("cancel")) })
	})
	keepSource := context.AfterFunc(ctx, stopReading)

	go func() {
		source := &streamReader{reader: reader, total: size, onProgress: onProgress}
		failure := files.Upload(ctx, name, source, size)
		// The exact count read from the source, also when the upload stopped short: the part left on the server is
		// never longer than this, which is how the page recognises it later.
		reportProgress(onProgress, source.transferred, size)
		if failure == nil {
			// The source was read to its end: nothing to cancel, only the lock to give back.
			keepSource()
			guard("upload", func() { reader.Call("releaseLock") })
		}
		// On failure nothing more will be read; cancelling tells the source so it can stop producing.
		cancel()
		settleDone(nil, failure)
	}()
	return result
}

// streamReader reads a ReadableStreamDefaultReader of Uint8Array chunks as an io.Reader.
type streamReader struct {
	reader      js.Value
	rest        []byte
	transferred int64
	total       int64
	onProgress  js.Value
	reported    time.Time
}

func (r *streamReader) Read(p []byte) (int, error) {
	for len(r.rest) == 0 {
		var pending js.Value
		if !guard("upload", func() { pending = r.reader.Call("read") }) {
			return 0, &sshclient.Error{Code: sshclient.CodeError, Message: "the upload source can't be read"}
		}
		result, err := await(pending)
		if err != nil {
			return 0, &sshclient.Error{Code: sshclient.CodeError, Message: "reading the upload source failed: " + err.Error()}
		}
		if property(result, "done").Truthy() {
			return 0, io.EOF
		}
		r.rest = bytesFromJS(property(result, "value"))
	}
	n := copy(p, r.rest)
	r.rest = r.rest[n:]
	r.transferred += int64(n)
	if now := time.Now(); now.Sub(r.reported) >= progressEvery {
		r.reported = now
		reportProgress(r.onProgress, r.transferred, r.total)
	}
	return n, nil
}

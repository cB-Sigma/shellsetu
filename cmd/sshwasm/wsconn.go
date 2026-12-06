//go:build js && wasm

package main

import (
	"context"
	"io"
	"net"
	"sync"
	"syscall/js"
	"time"

	"github.com/cb-sigma/shellsetu/internal/sshclient"
)

const (
	// sendHighWater is how much the browser may hold unsent before Write waits. WebSocket.send never blocks or
	// fails for size, it only queues, so without this an upload would be copied into the tab's memory as fast as
	// the file can be read.
	sendHighWater = 1 << 20
	// maxFrame is the largest message sent; the relay accepts up to 1 MiB.
	maxFrame = 256 << 10
	// The browser has no event for "the send queue drained", so Write polls bufferedAmount, starting short.
	drainPollMin = 2 * time.Millisecond
	drainPollMax = 50 * time.Millisecond
)

// wsConn is a net.Conn over a browser WebSocket of binary messages: the transport to the relay.
//
// (github.com/coder/websocket has a js build too, but its writes don't look at bufferedAmount and its errors don't
// carry the close code the way the SSH client needs them, so this is a small one of our own.)
type wsConn struct {
	socket js.Value

	mu       sync.Mutex
	received [][]byte
	// arrived wakes Read; ended is closed when the socket is, by either side.
	arrived chan struct{}
	ended   chan struct{}
	endOnce sync.Once
	// closeCode is the code of the server's close; 0 while open and when this side closed.
	closeCode int

	// partial is the rest of a message Read has not handed out yet; only Read touches it.
	partial []byte
}

// dialWebSocket opens the relay's WebSocket. The browser tells a page nothing about why an opening failed (refused,
// 404 for an unknown target, 503 at the session limit all look the same), so the error can't either.
func dialWebSocket(ctx context.Context, url string) (*wsConn, error) {
	conn := &wsConn{arrived: make(chan struct{}, 1), ended: make(chan struct{})}
	if !guard("WebSocket", func() { conn.socket = js.Global().Get("WebSocket").New(url) }) {
		return nil, &sshclient.Error{Code: sshclient.CodeRelayUnreachable, Message: "the relay address is not a usable WebSocket URL"}
	}
	conn.socket.Set("binaryType", "arraybuffer")

	opened := make(chan struct{})
	var onOpen, onMessage, onClose js.Func
	onOpen = js.FuncOf(func(js.Value, []js.Value) any {
		close(opened)
		return nil
	})
	onMessage = js.FuncOf(func(_ js.Value, args []js.Value) any {
		data := args[0].Get("data")
		if data.Type() != js.TypeObject || !data.InstanceOf(js.Global().Get("ArrayBuffer")) {
			// The relay sends only binary messages; text means this isn't the relay.
			_ = conn.Close()
			return nil
		}
		message := make([]byte, data.Get("byteLength").Int())
		js.CopyBytesToGo(message, uint8Array.New(data))
		conn.mu.Lock()
		conn.received = append(conn.received, message)
		conn.mu.Unlock()
		select {
		case conn.arrived <- struct{}{}:
		default:
		}
		return nil
	})
	onClose = js.FuncOf(func(_ js.Value, args []js.Value) any {
		conn.end(args[0].Get("code").Int())
		// The last event this socket sends.
		onOpen.Release()
		onMessage.Release()
		onClose.Release()
		return nil
	})
	conn.socket.Call("addEventListener", "open", onOpen)
	conn.socket.Call("addEventListener", "message", onMessage)
	conn.socket.Call("addEventListener", "close", onClose)

	select {
	case <-opened:
		return conn, nil
	case <-conn.ended:
		return nil, &sshclient.Error{Code: sshclient.CodeRelayUnreachable, Message: "the relay's WebSocket could not be opened (network, relay down, unknown server or session limit)"}
	case <-ctx.Done():
		_ = conn.Close()
		return nil, ctx.Err()
	}
}

// end marks the connection over. code is the server's close code, or 0 when this side closes.
func (c *wsConn) end(code int) {
	c.endOnce.Do(func() {
		c.mu.Lock()
		c.closeCode = code
		c.mu.Unlock()
		close(c.ended)
	})
}

// CloseCode implements sshclient.CloseCoder.
func (c *wsConn) CloseCode() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeCode
}

func (c *wsConn) Read(p []byte) (int, error) {
	for len(c.partial) == 0 {
		c.mu.Lock()
		if len(c.received) > 0 {
			c.partial = c.received[0]
			c.received[0] = nil
			c.received = c.received[1:]
		}
		c.mu.Unlock()
		if len(c.partial) > 0 {
			break
		}
		select {
		case <-c.arrived:
		case <-c.ended:
			// Messages that arrived before the close are still delivered.
			c.mu.Lock()
			pending := len(c.received)
			c.mu.Unlock()
			if pending == 0 {
				return 0, io.EOF
			}
		}
	}
	n := copy(p, c.partial)
	c.partial = c.partial[n:]
	return n, nil
}

func (c *wsConn) Write(p []byte) (int, error) {
	written := 0
	for written < len(p) {
		poll := drainPollMin
		for c.socket.Get("bufferedAmount").Int() > sendHighWater {
			select {
			case <-c.ended:
				return written, net.ErrClosed
			case <-time.After(poll):
				poll = min(poll*2, drainPollMax)
			}
		}
		select {
		case <-c.ended:
			return written, net.ErrClosed
		default:
		}
		frame := p[written:min(written+maxFrame, len(p))]
		if !guard("WebSocket.send", func() { c.socket.Call("send", bytesToJS(frame)) }) {
			return written, net.ErrClosed
		}
		written += len(frame)
	}
	return written, nil
}

func (c *wsConn) Close() error {
	c.end(0)
	guard("WebSocket.close", func() { c.socket.Call("close", 1000) })
	return nil
}

// A WebSocket has no addresses or deadlines worth reporting; the SSH client needs neither.

func (c *wsConn) LocalAddr() net.Addr              { return relayAddr{} }
func (c *wsConn) RemoteAddr() net.Addr             { return relayAddr{} }
func (c *wsConn) SetDeadline(time.Time) error      { return nil }
func (c *wsConn) SetReadDeadline(time.Time) error  { return nil }
func (c *wsConn) SetWriteDeadline(time.Time) error { return nil }

type relayAddr struct{}

func (relayAddr) Network() string { return "websocket" }
func (relayAddr) String() string  { return "relay" }

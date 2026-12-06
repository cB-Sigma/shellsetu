package main

import (
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/cb-sigma/shellsetu/internal/devauth"
	httpapi "github.com/cb-sigma/shellsetu/internal/http"
	"github.com/cb-sigma/shellsetu/internal/mesh"
)

// tailscaleCapability is the app capability the fake tailnet grants.
const tailscaleCapability = "e2e.example/cap/shellsetu"

// tailscaleTag is the tag of the servers the grant names by tag.
const tailscaleTag = "tag:e2e"

// startTailscale starts a fake tailscaled's LocalAPI on a unix socket in which the browser's address (127.0.0.1) is
// Ada's node, and every target whose address is not 127.0.0.1 is a tagged server node. Ada's grant names the first
// of them by its address and the others by their tag (tag:e2e), so both forms are exercised; a target at 127.0.0.1
// is her own laptop, which no grant names. The relay asks it as the mesh access check. The controls
// (/_admin/revoke?target=<address or tag>[&restore=1], /_admin/status?code=, /_admin/calls) are served over http on
// another port, whose address is returned. With discovery, the servers come from the fake's status instead of the access service:
// the nodes tagged tag:e2e, tag:e2e-first or tag:e2e-stray (a stray node no grant names), each named after its target;
// /_admin/tags changes a node's tags (node=ts-<name>&tags=...).
func startTailscale(access *httpapi.Access, targets []httpapi.Target, discovery bool) (string, error) {
	fake := &devauth.Tailscale{
		Capability: tailscaleCapability,
		Nodes:      []devauth.TailscaleNode{{ID: 1, StableID: "ts-browser", Addresses: []string{"127.0.0.1"}, UserID: 10, Login: pageUser}},
	}
	// The first server is granted by its address only (its tag is in no grant), the others by tag:e2e: so the suite
	// can take the first one's address out of the grant and nothing else grants it.
	first := ""
	for i, target := range targets {
		if target.Host == "127.0.0.1" {
			continue
		}
		tag := tailscaleTag
		if first == "" {
			first, tag = target.Host, "tag:e2e-first"
		}
		fake.Nodes = append(fake.Nodes, devauth.TailscaleNode{
			ID: int64(100 + i), StableID: "ts-" + target.Name, Addresses: []string{target.Host}, UserID: 99, Tags: []string{tag}, HostName: target.Name,
		})
	}
	fake.Nodes = append(fake.Nodes, devauth.TailscaleNode{ID: 99, StableID: "ts-stray", Addresses: []string{strayAddress}, UserID: 99, Tags: []string{"tag:e2e-stray"}, HostName: "stray"})
	fake.Nodes[0].Targets = [][]string{{tailscaleTag}}
	if first != "" {
		fake.Nodes[0].Targets = append(fake.Nodes[0].Targets, []string{first})
	}

	dir, err := os.MkdirTemp("", "e2e-ts")
	if err != nil {
		return "", err
	}
	socket := filepath.Join(dir, "tailscaled.sock")
	if _, err := fake.ListenUnix(socket); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	removeOnExit(dir)
	controls, err := serve(fake.Admin())
	if err != nil {
		return "", err
	}
	gate, err := mesh.NewTailscale(mesh.TailscaleOptions{Socket: socket, Capability: tailscaleCapability})
	if err != nil {
		return "", err
	}
	if discovery {
		if access.Discovery, err = gate.Discover([]string{tailscaleTag, "tag:e2e-first", "tag:e2e-stray"}, 2*time.Second); err != nil {
			return "", err
		}
		access.Directory = nil
	}
	// Rechecked twice a second, so that the suite sees a cut within its patience.
	access.Gate, access.MeshRecheckEvery, access.MeshSilenceLimit = gate, 500*time.Millisecond, 10*time.Second
	return controls, nil
}

// removeOnExit removes dir when the suite stops this process (SIGTERM or SIGINT), and then exits.
func removeOnExit(dir string) {
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	go func() {
		<-stop
		_ = os.RemoveAll(dir)
		os.Exit(0)
	}()
}

//go:build !no_gcpkms

package kms

import (
	"context"
	"testing"
)

// TestTheCloudKMSClientOutlivesItsFirstRequest: the client is built with a context that the request that built it
// does not cancel, so that its token sources can still refresh after that request has ended.
func TestTheCloudKMSClientOutlivesItsFirstRequest(t *testing.T) {
	var given context.Context
	built := newGCPClient
	t.Cleanup(func() { newGCPClient = built })
	newGCPClient = func(ctx context.Context) (gcpAPI, error) {
		given = ctx
		return nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	if _, err := NewGCP("projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", nil).client(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	if given == nil || given.Err() != nil {
		t.Errorf("the client's context ends with the request: %v", given)
	}
}

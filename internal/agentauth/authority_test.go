package agentauth

import "testing"

func TestTheReplayStoreIsNeverRetried(t *testing.T) {
	options, err := redisOptions("rediss://:secret@redis.example:6380/2")
	if err != nil {
		t.Fatal(err)
	}
	if options.MaxRetries != -1 || options.Addr != "redis.example:6380" || options.DB != 2 || options.TLSConfig == nil {
		t.Errorf("options: retries %d, addr %s, db %d, tls %v", options.MaxRetries, options.Addr, options.DB, options.TLSConfig != nil)
	}
	if _, err := redisOptions("http://redis.example"); err == nil {
		t.Error("an http URL was taken")
	}
}

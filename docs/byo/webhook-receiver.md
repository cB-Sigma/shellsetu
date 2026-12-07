# Receive webhooks

Anything that can answer an https POST can receive the relay's session events: a small service of your own, a
serverless function, or an ingestion endpoint of your SIEM. This page is what a receiver must do, with signature
checking in Go, Python and Node.js. The events themselves are described on [Webhooks](../integrations/webhooks.md).

## What a receiver must do

1. **Read the raw body** before parsing it: the signature covers the bytes.
2. **Check the signature**: `X-WebSSH-Signature` is `sha256=` and the lowercase hex of
   HMAC-SHA256(key = `EVENTS_WEBHOOK_SECRET`, message = `X-WebSSH-Timestamp` + `"."` + body). Compare in constant time.
3. **Refuse an old timestamp**: more than 5 minutes from your clock is a replay.
4. **Drop repeats** by the event's `id` (remember the IDs of the last few minutes): an event can arrive twice.
5. **Answer `2xx` quickly** and do the work afterwards. After 5 seconds the relay counts a timeout and sends the event
   again. A `3xx` or a `4xx` other than `429` drops the event.
6. **Route on the body's `type`**, not on `X-WebSSH-Event`, which the signature does not cover. Ignore types and fields
   you do not know.

**Test vector**: secret `s3cret`, timestamp `1700000000`, body `{"v":1}` give
`sha256=bf81b0df9ab63212348caadf6ab8b1fc3d2c0c0cb838b2f767a6c1f11d1fa717`.

## Signature checking

=== "Go"

    ```go
    package receiver

    import (
    	"crypto/hmac"
    	"crypto/sha256"
    	"encoding/hex"
    	"io"
    	"net/http"
    	"strconv"
    	"strings"
    	"time"
    )

    // Verify reads the request's body and reports it when the signature and the timestamp hold.
    func Verify(req *http.Request, secret []byte) ([]byte, bool) {
    	body, err := io.ReadAll(io.LimitReader(req.Body, 1<<20))
    	if err != nil {
    		return nil, false
    	}
    	timestamp := req.Header.Get("X-WebSSH-Timestamp")
    	seconds, err := strconv.ParseInt(timestamp, 10, 64)
    	if err != nil || time.Since(time.Unix(seconds, 0)).Abs() > 5*time.Minute {
    		return nil, false
    	}
    	got, ok := strings.CutPrefix(req.Header.Get("X-WebSSH-Signature"), "sha256=")
    	sent, err := hex.DecodeString(got)
    	if !ok || err != nil {
    		return nil, false
    	}
    	mac := hmac.New(sha256.New, secret)
    	mac.Write([]byte(timestamp + "."))
    	mac.Write(body)
    	return body, hmac.Equal(sent, mac.Sum(nil))
    }
    ```

=== "Python"

    ```python
    import hashlib
    import hmac
    import re
    import time

    def verify(headers, body: bytes, secret: bytes) -> bool:
        """headers: the request's headers; body: the raw request body, unparsed. Never raises."""
        timestamp = headers.get("X-WebSSH-Timestamp") or ""
        signature = headers.get("X-WebSSH-Signature") or ""
        if not re.fullmatch(r"[0-9]{1,12}", timestamp) or abs(time.time() - int(timestamp)) > 300:
            return False
        expected = "sha256=" + hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected.encode(), signature.encode("utf-8", "replace"))
    ```

=== "Node.js"

    ```js
    import { createHmac, timingSafeEqual } from "node:crypto";

    // headers: the request's headers (lower-case names, as Node gives them); body: the raw body as a Buffer.
    export function verify(headers, body, secret) {
      const timestamp = headers["x-webssh-timestamp"] ?? "";
      const signature = headers["x-webssh-signature"] ?? "";
      if (!/^[0-9]{1,12}$/.test(timestamp) || Math.abs(Date.now() / 1000 - Number(timestamp)) > 300) return false;
      const expected = "sha256=" + createHmac("sha256", secret).update(timestamp + ".").update(body).digest("hex");
      const a = Buffer.from(expected);
      const b = Buffer.from(signature);
      return a.length === b.length && timingSafeEqual(a, b);
    }
    ```

The Go and Python versions are the ones in [WEBHOOKS.md](../WEBHOOKS.md#signature).

## A minimal receiver

A complete receiver in Go that verifies, drops repeats and writes each event as one line for your log shipper:

```go
package main

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"example.com/receiver" // the Verify function above
)

func main() {
	secret := []byte(os.Getenv("EVENTS_WEBHOOK_SECRET"))
	var mu sync.Mutex
	seen := map[string]time.Time{}

	http.HandleFunc("POST /shellsetu", func(w http.ResponseWriter, r *http.Request) {
		body, ok := receiver.Verify(r, secret)
		if !ok {
			http.Error(w, "bad signature", http.StatusUnauthorized)
			return
		}
		var event struct {
			ID   string `json:"id"`
			Type string `json:"type"`
		}
		if json.Unmarshal(body, &event) != nil || event.ID == "" {
			http.Error(w, "bad event", http.StatusBadRequest)
			return
		}
		mu.Lock()
		for id, at := range seen { // forget what is older than the replay window
			if time.Since(at) > 10*time.Minute {
				delete(seen, id)
			}
		}
		repeat := !seen[event.ID].IsZero()
		seen[event.ID] = time.Now()
		mu.Unlock()
		if !repeat {
			os.Stdout.Write(append(body, '\n')) // hand it to your log pipeline
		}
		w.WriteHeader(http.StatusNoContent)
	})
	log.Fatal(http.ListenAndServe(":8080", nil))
}
```

Put it behind TLS and set the relay's `EVENTS_WEBHOOK_URL` to its https address.

[Backstage's sessions backend](../integrations/backstage.md#the-sessions-backend) is a complete receiver with storage
and a UI.

## Check it works

1. Run your verification against the test vector above: it must accept it, and refuse it with one byte changed.
2. Point the relay at the receiver and open a session: `session.opened` arrives and verifies.
3. Restart the receiver while a session runs: the relay retries (1, 2 and 4 seconds apart) and the event arrives.

## Limits

- Delivery is at most four tries; events are held in the relay's memory only. Keep the relay's log as well.
- A request is at most what the relay sends for one event; the sample limits bodies to 1 MiB.

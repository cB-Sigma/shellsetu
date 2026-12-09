package policy

import (
	"container/list"
	"sync"
	"time"
)

// maxRemembered bounds the yeses remembered: past it, the one used longest ago is forgotten.
const maxRemembered = 4096

// yesCache remembers the decision point's yeses for ttl each (never a no or a failure), in least-recently-used order,
// at most maxRemembered of them. A ttl of 0 remembers nothing.
type yesCache struct {
	ttl     time.Duration
	mu      sync.Mutex
	order   *list.List
	entries map[string]*list.Element
}

// remembered is one yes: the request it answered, and until when it holds.
type remembered struct {
	key   string
	until time.Time
}

func newYesCache(ttl time.Duration) *yesCache {
	return &yesCache{ttl: ttl, order: list.New(), entries: map[string]*list.Element{}}
}

// holds reports whether a yes for key is remembered at now (and makes it the most recently used).
func (c *yesCache) holds(key string, now time.Time) bool {
	if c.ttl <= 0 {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	element, ok := c.entries[key]
	if !ok {
		return false
	}
	if !now.Before(element.Value.(*remembered).until) {
		c.order.Remove(element)
		delete(c.entries, key)
		return false
	}
	c.order.MoveToFront(element)
	return true
}

// remember keeps a yes for key from now for the cache's ttl.
func (c *yesCache) remember(key string, now time.Time) {
	if c.ttl <= 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if element, ok := c.entries[key]; ok {
		element.Value.(*remembered).until = now.Add(c.ttl)
		c.order.MoveToFront(element)
		return
	}
	if c.order.Len() >= maxRemembered {
		oldest := c.order.Back()
		c.order.Remove(oldest)
		delete(c.entries, oldest.Value.(*remembered).key)
	}
	c.entries[key] = c.order.PushFront(&remembered{key: key, until: now.Add(c.ttl)})
}

// size is how many yeses are remembered (tests).
func (c *yesCache) size() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

package traffic

import (
	"hash/fnv"
	"sync"

	"github.com/Autumn-27/artex/config"
)

const (
	defaultStickyCacheSize = 100000
	stickyCacheShards      = 64
)

func effectiveStickyCacheSize() int {
	if sz := config.Snapshot().Config.Traffic.StickyCacheSize; sz > 0 {
		return sz
	}
	return defaultStickyCacheSize
}

type clockEntry struct {
	key string
	val string
	ref bool
}

type cacheShard struct {
	mu    sync.Mutex
	cap   int
	hand  int
	ring  []*clockEntry
	index map[string]int // key -> index in ring
}

// shardedCache is a 64-shard bounded clock/LRU cache that replaces full-map
// wipes on 100k+ host tables with O(1) amortized per-shard eviction.
type shardedCache struct {
	capacity int
	shards   [stickyCacheShards]cacheShard
}

func newShardedCache(capacity int) *shardedCache {
	if capacity <= 0 {
		capacity = defaultStickyCacheSize
	}
	if capacity < stickyCacheShards {
		capacity = stickyCacheShards
	}
	c := &shardedCache{capacity: capacity}
	perShard := (capacity + stickyCacheShards - 1) / stickyCacheShards
	if perShard < 1 {
		perShard = 1
	}
	for i := range c.shards {
		c.shards[i].cap = perShard
		c.shards[i].index = make(map[string]int)
	}
	return c
}

func (c *shardedCache) shardFor(key string) *cacheShard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &c.shards[h.Sum32()%stickyCacheShards]
}

func (c *shardedCache) Get(key string) (string, bool) {
	if c == nil || key == "" {
		return "", false
	}
	s := c.shardFor(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	if idx, ok := s.index[key]; ok {
		e := s.ring[idx]
		e.ref = true
		return e.val, true
	}
	return "", false
}

func (c *shardedCache) Set(key, val string) {
	if c == nil || key == "" {
		return
	}
	s := c.shardFor(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	if idx, ok := s.index[key]; ok {
		e := s.ring[idx]
		e.val = val
		e.ref = true
		return
	}
	if len(s.ring) < s.cap {
		idx := len(s.ring)
		s.ring = append(s.ring, &clockEntry{key: key, val: val, ref: true})
		s.index[key] = idx
		return
	}
	// Clock sweep within this shard only: evicts the first unreferenced slot.
	n := len(s.ring)
	for i := 0; i < n*2; i++ {
		if s.hand >= n {
			s.hand = 0
		}
		cur := s.ring[s.hand]
		if !cur.ref {
			delete(s.index, cur.key)
			cur.key = key
			cur.val = val
			cur.ref = true
			s.index[key] = s.hand
			s.hand = (s.hand + 1) % n
			return
		}
		cur.ref = false
		s.hand = (s.hand + 1) % n
	}
	// Fallback (unreachable unless ring empty)
	s.hand = 0
}

func (c *shardedCache) Delete(key string) {
	if c == nil || key == "" {
		return
	}
	s := c.shardFor(key)
	s.mu.Lock()
	defer s.mu.Unlock()
	c.deleteLocked(s, key)
}

func (c *shardedCache) deleteLocked(s *cacheShard, key string) {
	idx, ok := s.index[key]
	if !ok {
		return
	}
	last := len(s.ring) - 1
	if idx != last {
		moved := s.ring[last]
		s.ring[idx] = moved
		s.index[moved.key] = idx
	}
	s.ring[last] = nil
	s.ring = s.ring[:last]
	delete(s.index, key)
	if len(s.ring) == 0 {
		s.hand = 0
	} else if s.hand >= len(s.ring) {
		s.hand = 0
	}
}

func (c *shardedCache) DeleteMatchingValue(drop func(val string) bool) {
	if c == nil || drop == nil {
		return
	}
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		for j := len(s.ring) - 1; j >= 0; j-- {
			if drop(s.ring[j].val) {
				c.deleteLocked(s, s.ring[j].key)
			}
		}
		s.mu.Unlock()
	}
}

func (c *shardedCache) Len() int {
	if c == nil {
		return 0
	}
	total := 0
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		total += len(s.ring)
		s.mu.Unlock()
	}
	return total
}

func (c *shardedCache) Clear() {
	if c == nil {
		return
	}
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		s.ring = nil
		s.index = make(map[string]int)
		s.hand = 0
		s.mu.Unlock()
	}
}

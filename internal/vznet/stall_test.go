package vznet

import (
	"context"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A8: a high-rate connect test through the stack to a local sink. It
// reports the rate of connects that took a second or more (a lost SYN or
// SYN-ACK costs one retransmission: the spike saw about 0.05 % at about
// 2,800 connects/s) and fails only on a hard failure. VZNET_CONNECTS sets
// the count (default 3000).
func TestHighRateConnects(t *testing.T) {
	n := 3000
	if v, err := strconv.Atoi(os.Getenv("VZNET_CONNECTS")); err == nil && v > 0 {
		n = v
	}
	if testing.Short() {
		n = 300
	}
	w := newWorld(t)
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = c.Read(make([]byte, 1)); _ = c.Close() }()
		}
	}()
	w.route(ap(pubA, 80), l.Addr().String())
	g := w.startGuest(w.state(ModeIsolated))

	const workers = 16
	var next, stalls, slowest atomic.Int64
	var mu sync.Mutex
	var failures []error
	var wg sync.WaitGroup
	start := time.Now()
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for next.Add(1) <= int64(n) {
				t0 := time.Now()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				c, err := g.dial(ctx, ap(pubA, 80))
				cancel()
				d := time.Since(t0)
				if err != nil {
					mu.Lock()
					failures = append(failures, err)
					mu.Unlock()
					continue
				}
				_ = c.Close()
				if d >= 900*time.Millisecond {
					stalls.Add(1)
				}
				for {
					s := slowest.Load()
					if int64(d) <= s || slowest.CompareAndSwap(s, int64(d)) {
						break
					}
				}
			}
		}()
	}
	wg.Wait()
	el := time.Since(start)
	t.Logf("A8: %d connects in %v (%.0f/s); %d of 1 s or more (%.3f %%); slowest %v; %d failed",
		n, el.Round(time.Millisecond), float64(n)/el.Seconds(), stalls.Load(),
		100*float64(stalls.Load())/float64(n), time.Duration(slowest.Load()).Round(time.Millisecond), len(failures))
	if len(failures) > 0 {
		t.Fatalf("%d connects failed; first: %v", len(failures), failures[0])
	}
}

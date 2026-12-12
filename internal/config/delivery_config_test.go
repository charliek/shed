package config

import (
	"testing"
	"time"
)

// TestDeliveryTimeout: delivery.timeout defaults to 30 s, takes a set value,
// and is refused outside 1 s to 10 min.
func TestDeliveryTimeout(t *testing.T) {
	if got := (&ServerConfig{}).DeliveryTimeout(); got != 30*time.Second {
		t.Fatalf("default = %s", got)
	}
	for _, tc := range []struct {
		d  time.Duration
		ok bool
	}{{0, true}, {time.Second, true}, {45 * time.Second, true}, {10 * time.Minute, true},
		{500 * time.Millisecond, false}, {-time.Second, false}, {11 * time.Minute, false}} {
		c := &ServerConfig{Delivery: &DeliveryConfig{Timeout: Duration(tc.d)}}
		if err := c.validateDelivery(); (err == nil) != tc.ok {
			t.Errorf("delivery.timeout %s: %v, want ok %v", tc.d, err, tc.ok)
		}
		if tc.ok && tc.d > 0 && c.DeliveryTimeout() != tc.d {
			t.Errorf("DeliveryTimeout() = %s, want %s", c.DeliveryTimeout(), tc.d)
		}
	}
}

// TestDeliveryRefreshInterval (plan 048 P-i): delivery.refresh_interval
// defaults to 10 min (zero too), takes a set value, and is refused outside
// 1 min to 1 h, with its bounds in the error.
func TestDeliveryRefreshInterval(t *testing.T) {
	if got := (&ServerConfig{}).DeliveryRefreshInterval(); got != 10*time.Minute {
		t.Fatalf("default = %s", got)
	}
	for _, tc := range []struct {
		d  time.Duration
		ok bool
	}{{0, true}, {time.Minute, true}, {25 * time.Minute, true}, {time.Hour, true},
		{59 * time.Second, false}, {-time.Minute, false}, {time.Hour + time.Second, false}} {
		t.Run(tc.d.String(), func(t *testing.T) {
			c := &ServerConfig{Delivery: &DeliveryConfig{RefreshInterval: Duration(tc.d)}}
			err := c.validateDelivery()
			if (err == nil) != tc.ok {
				t.Errorf("delivery.refresh_interval %s: %v, want ok %v", tc.d, err, tc.ok)
			}
			if !tc.ok && (err == nil || err.Error() != "invalid delivery.refresh_interval: "+tc.d.String()+" (must be from 1m0s to 1h0m0s)") {
				t.Errorf("delivery.refresh_interval %s: error %v", tc.d, err)
			}
			want := tc.d
			if tc.d == 0 {
				want = 10 * time.Minute
			}
			if tc.ok && c.DeliveryRefreshInterval() != want {
				t.Errorf("DeliveryRefreshInterval() = %s, want %s", c.DeliveryRefreshInterval(), want)
			}
		})
	}
}

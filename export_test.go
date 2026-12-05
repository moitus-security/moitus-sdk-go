package moitus

import "time"

// SetClock sets the clock a Client's leases and signatures go by, for tests.
func SetClock(c *Client, now func() time.Time) {
	c.now = now
	c.keys.now = now
}

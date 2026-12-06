// Tests the deauth service with a fake runner, so no Wi-Fi hardware or root
// is needed.

package deauth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// fakeRunner records the call and returns a fixed error.
type fakeRunner struct {
	name string
	args []string
	err  error
	// block makes Run wait for ctx to end, so a test can exercise the
	// deadline path.
	block bool
}

func (f *fakeRunner) Run(ctx context.Context, name string, args ...string) error {
	f.name = name
	f.args = args
	if f.block {
		<-ctx.Done()
		return ctx.Err()
	}
	return f.err
}

func TestRunBroadcastArgs(t *testing.T) {
	r := &fakeRunner{}
	d := Deauther{Runner: r}
	sum, err := d.Run(context.Background(), Request{
		Interface: "wlan0mon",
		BSSID:     "02:11:22:33:44:55",
		Duration:  time.Second,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if r.name != "aireplay-ng" {
		t.Errorf("tool = %q, want aireplay-ng", r.name)
	}
	want := "--deauth 0 -a 02:11:22:33:44:55 wlan0mon"
	if got := strings.Join(r.args, " "); got != want {
		t.Errorf("args = %q, want %q", got, want)
	}
	if sum.Client != "" {
		t.Errorf("Client = %q, want empty for a broadcast", sum.Client)
	}
}

func TestRunTargetedArgs(t *testing.T) {
	r := &fakeRunner{}
	d := Deauther{Runner: r}
	_, err := d.Run(context.Background(), Request{
		Interface: "wlan0mon",
		BSSID:     "02:11:22:33:44:55",
		Client:    "0a:bb:cc:dd:ee:ff",
		Duration:  time.Second,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	want := "--deauth 0 -a 02:11:22:33:44:55 -c 0a:bb:cc:dd:ee:ff wlan0mon"
	if got := strings.Join(r.args, " "); got != want {
		t.Errorf("args = %q, want %q", got, want)
	}
}

func TestRunRejects(t *testing.T) {
	d := Deauther{Runner: &fakeRunner{}}
	cases := []struct {
		name string
		req  Request
	}{
		{"no interface", Request{BSSID: "02:11:22:33:44:55", Duration: time.Second}},
		{"bad bssid", Request{Interface: "wlan0mon", BSSID: "nope", Duration: time.Second}},
		{"bad client", Request{Interface: "wlan0mon", BSSID: "02:11:22:33:44:55", Client: "nope", Duration: time.Second}},
		{"zero duration", Request{Interface: "wlan0mon", BSSID: "02:11:22:33:44:55"}},
		{"over the cap", Request{Interface: "wlan0mon", BSSID: "02:11:22:33:44:55", Duration: 2 * DefaultMaxDuration}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := d.Run(context.Background(), c.req); err == nil {
				t.Fatal("want an error, got nil")
			}
		})
	}
}

// A run that lasts the whole duration ends because the deadline stopped the
// tool, which is success.
func TestRunDeadlineIsSuccess(t *testing.T) {
	r := &fakeRunner{block: true}
	d := Deauther{Runner: r}
	sum, err := d.Run(context.Background(), Request{
		Interface: "wlan0mon",
		BSSID:     "02:11:22:33:44:55",
		Duration:  20 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.Ran <= 0 {
		t.Errorf("Ran = %s, want > 0", sum.Ran)
	}
}

// A tool failure before the deadline (like the interface not being in monitor
// mode) is surfaced.
func TestRunToolError(t *testing.T) {
	r := &fakeRunner{err: errors.New("monitor mode is not enabled")}
	d := Deauther{Runner: r}
	_, err := d.Run(context.Background(), Request{
		Interface: "wlan0mon",
		BSSID:     "02:11:22:33:44:55",
		Duration:  time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "monitor mode") {
		t.Fatalf("want the tool error, got %v", err)
	}
}

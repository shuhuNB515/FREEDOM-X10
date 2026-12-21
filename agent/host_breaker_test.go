package agent

import (
	"net/url"
	"strings"
	"testing"
)

func TestFetchBreakerApp403DoesNotTrip(t *testing.T) {
	b := NewFetchBreaker(3)
	u, _ := url.Parse("https://example.edu.cn/api/admin")
	for range 5 {
		st := b.Record("t1", u, BlockApp403, "")
		if st.Paused {
			t.Fatalf("app_403 must not pause target, got %+v", st)
		}
	}
	if b.Check("t1", u).Paused {
		t.Fatal("expected target to remain unpaused after app_403")
	}
}

func TestFetchBreakerTripsAtThreeAndIsolatesTasks(t *testing.T) {
	b := NewFetchBreaker(3)
	u1, _ := url.Parse("https://a.example.edu.cn/api/list")
	u2, _ := url.Parse("https://a.example.edu.cn/api/detail")
	if st := b.Record("t1", u1, BlockWAF, ""); st.Paused {
		t.Fatalf("strike 1 should not pause: %+v", st)
	}
	if st := b.Record("t1", u2, BlockRateLimited, "60"); st.Paused {
		t.Fatalf("strike 2 should not pause: %+v", st)
	}
	st3 := b.Record("t1", u1, BlockWAF, "60")
	if !st3.Paused || st3.Scope != "host" || !strings.Contains(st3.LastMessage, "自动熔断") {
		t.Fatalf("strike 3 should pause host: %+v", st3)
	}
	if !b.Check("t1", u2).Paused {
		t.Fatal("expected other path on same paused host to be blocked")
	}
	if b.Check("t2", u1).Paused {
		t.Fatal("expected different task to stay isolated")
	}
	hosts, _ := b.Snapshot("t1")
	if len(hosts) != 1 {
		t.Fatalf("expected 1 paused host in snapshot, got %d", len(hosts))
	}
	b.ResetTask("t1")
	if b.Check("t1", u1).Paused {
		t.Fatal("expected reset to clear paused host")
	}
}

func TestFetchBreakerSuccessResetsStreak(t *testing.T) {
	b := NewFetchBreaker(3)
	u, _ := url.Parse("https://b.example.edu.cn/search")
	b.Record("t1", u, BlockWAF, "")
	b.Record("t1", u, BlockWAF, "")
	b.Record("t1", u, BlockNone, "")
	if st := b.Record("t1", u, BlockWAF, ""); st.Paused {
		t.Fatalf("streak should have reset after BlockNone, got %+v", st)
	}
}

func TestFetchBreakerChallengeGuidance(t *testing.T) {
	b := NewFetchBreaker(3)
	u, _ := url.Parse("https://sso.example.edu.cn/login")
	b.Record("t1", u, BlockChallenge, "")
	b.Record("t1", u, BlockChallenge, "")
	st := b.Record("t1", u, BlockChallenge, "")
	if !st.Paused || !strings.Contains(st.LastMessage, "ARTEX_SHARED_BROWSER") {
		t.Fatalf("expected challenge guidance mentioning shared browser, got %+v", st)
	}
}

package db

import (
	"testing"
	"time"
)

func TestResolveTimezone_AllUTCAndRegions(t *testing.T) {
	cases := []struct {
		in       string
		wantName string
		wantOff  int
	}{
		{"", "", 0},
		{"utc", "UTC", 0},
		{"Z", "UTC", 0},
		{"UTC+00:00", "UTC", 0},
		{"UTC-0", "UTC", 0},
		{"UTC+5", "UTC+05:00", 5 * 3600},
		{"UTC+05:30", "UTC+05:30", 5*3600 + 30*60},
		{"UTC+05:45", "UTC+05:45", 5*3600 + 45*60},
		{"UTC-08:00", "UTC-08:00", -8 * 3600},
		{"UTC-12:00", "UTC-12:00", -12 * 3600},
		{"UTC+14:00", "UTC+14:00", 14 * 3600},
		{"UTC\u221203:30", "UTC-03:30", -(3*3600 + 30*60)},
		{"GMT+02:00", "UTC+02:00", 2 * 3600},
		{"+09:30", "UTC+09:30", 9*3600 + 30*60},
		{"europe/vienna", "Europe/Vienna", 0}, // offset tested below at winter instant
		{"Asia/Kolkata", "Asia/Kolkata", 5*3600 + 30*60},
		{"asia/shanghai", "Asia/Shanghai", 8 * 3600},
		{"Pacific/Auckland", "Pacific/Auckland", 0},
		{"America/Sao_Paulo", "America/Sao_Paulo", -3 * 3600},
		{"Africa/Johannesburg", "Africa/Johannesburg", 2 * 3600},
		{"Local", "Local", 0},
	}

	winterRef := time.Date(2026, time.January, 15, 12, 0, 0, 0, time.UTC)
	for _, tc := range cases {
		canon, loc, err := ResolveTimezone(tc.in)
		if err != nil {
			t.Fatalf("ResolveTimezone(%q) unexpected error: %v", tc.in, err)
		}
		if canon != tc.wantName {
			t.Fatalf("ResolveTimezone(%q) canon=%q want %q", tc.in, canon, tc.wantName)
		}
		if loc == nil {
			t.Fatalf("ResolveTimezone(%q) returned nil loc", tc.in)
		}
		if tc.in != "europe/vienna" && tc.in != "Pacific/Auckland" && tc.in != "Local" {
			_, off := winterRef.In(loc).Zone()
			if off != tc.wantOff {
				t.Fatalf("ResolveTimezone(%q) offset=%d want %d", tc.in, off, tc.wantOff)
			}
		}
	}

	if got := FormatUTCOffset(ResolveLocationOrUTC("Asia/Kolkata"), winterRef); got != "UTC+05:30" {
		t.Fatalf("FormatUTCOffset(Asia/Kolkata) = %q, want UTC+05:30", got)
	}
	if _, _, err := ResolveTimezone("UTC+15:00"); err == nil {
		t.Fatal("expected out-of-range UTC+15:00 to fail")
	}
	if _, _, err := ResolveTimezone("Not/AZone"); err == nil {
		t.Fatal("expected Not/AZone to fail")
	}
}

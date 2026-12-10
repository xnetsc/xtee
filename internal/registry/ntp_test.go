package registry

import (
	"reflect"
	"testing"
)

func TestParseNTPServersValid(t *testing.T) {
	got, err := ParseNTPServers([]byte(`["time.google.com", "pool.ntp.org", "192.0.2.10", "ntp.example.com:123", "127.0.0.1:11230"]`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"time.google.com", "pool.ntp.org", "192.0.2.10", "ntp.example.com:123", "127.0.0.1:11230"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseNTPServers = %v, want %v", got, want)
	}
}

func TestParseNTPServersEmpty(t *testing.T) {
	got, err := ParseNTPServers([]byte(`[]`))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("ParseNTPServers of an empty list = %v, want empty", got)
	}
}

func TestParseNTPServersMalformed(t *testing.T) {
	for _, b := range []string{
		`not json`,
		`{"servers": ["a"]}`,
		`"time.google.com"`,
		`[123]`,
		`[""]`,
		`["time google.com"]`,
		`["time.google.com", ""]`,
	} {
		if _, err := ParseNTPServers([]byte(b)); err == nil {
			t.Fatalf("ParseNTPServers(%s) succeeded, want error", b)
		}
	}
}

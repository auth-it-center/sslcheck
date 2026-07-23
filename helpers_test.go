package main

import (
	"flag"
	"reflect"
	"testing"
	"time"
)

func newTestFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.Duration("timeout", 8*time.Second, "")
	fs.Int("c", 10, "")
	fs.Bool("json", false, "")
	fs.Bool("strict", false, "")
	fs.String("port", "443", "")
	return fs
}

func TestReorderArgs(t *testing.T) {
	fs := newTestFlagSet()
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "flags before targets, unchanged",
			in:   []string{"--json", "example.com"},
			want: []string{"--json", "example.com"},
		},
		{
			name: "bool flag after target",
			in:   []string{"example.com", "--json"},
			want: []string{"--json", "example.com"},
		},
		{
			name: "value flag after target",
			in:   []string{"example.com", "--port", "8443"},
			want: []string{"--port", "8443", "example.com"},
		},
		{
			name: "value flag with = after target",
			in:   []string{"example.com", "--port=8443"},
			want: []string{"--port=8443", "example.com"},
		},
		{
			name: "flags interleaved with multiple targets",
			in:   []string{"a.com", "--strict", "b.com", "--port", "8443", "c.com"},
			want: []string{"--strict", "--port", "8443", "a.com", "b.com", "c.com"},
		},
		{
			name: "terminator stops reordering",
			in:   []string{"a.com", "--", "--json"},
			want: []string{"a.com", "--", "--json"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := reorderArgs(tc.in, fs)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("reorderArgs(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

func TestSplitAttachedShortFlags(t *testing.T) {
	fs := newTestFlagSet()
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "attached short value",
			in:   []string{"-c4"},
			want: []string{"-c", "4"},
		},
		{
			name: "already spaced, untouched",
			in:   []string{"-c", "4"},
			want: []string{"-c", "4"},
		},
		{
			name: "= form untouched",
			in:   []string{"-c=4"},
			want: []string{"-c=4"},
		},
		{
			name: "long flag untouched",
			in:   []string{"-json"},
			want: []string{"-json"},
		},
		{
			name: "unknown short flag untouched",
			in:   []string{"-x4"},
			want: []string{"-x4"},
		},
		{
			name: "target hostname untouched",
			in:   []string{"example.com"},
			want: []string{"example.com"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := splitAttachedShortFlags(tc.in, fs)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("splitAttachedShortFlags(%v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

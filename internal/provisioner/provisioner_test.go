package provisioner

import "testing"

func TestStripANSIRemovesConsoleColorCodes(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"plain line is untouched", "Connecting to host:22...", "Connecting to host:22..."},
		{
			"zerolog console colors are removed",
			"\x1b[90m1:53AM\x1b[0m \x1b[32mINF\x1b[0m \x1b[1minstalling system packages\x1b[0m",
			"1:53AM INF installing system packages",
		},
		{"empty stays empty", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := stripANSI(tc.in); got != tc.want {
				t.Fatalf("stripANSI(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

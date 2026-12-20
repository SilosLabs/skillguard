package slug

import "testing"

func TestMake(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"simple", "Hello World", "hello-world"},
		{"punctuation", "Go: the good parts!", "go-the-good-parts"},
		{"trim", "  spaced  ", "spaced"},
		{"empty", "", ""},
		{"unicode", "Crème Brûlée", "crème-brûlée"},
		{"repeated separators", "a -- b", "a-b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := Make(tt.in); got != tt.want {
				t.Errorf("Make(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

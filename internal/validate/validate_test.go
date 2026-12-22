package validate

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestHasControlChars(t *testing.T) {
	clean := []string{"", "sts.amazonaws.com", "api://AzureADTokenExchange", "naïve", "東京", "a b"}
	for _, s := range clean {
		assert.False(t, HasControlChars(s), "%q", s)
	}

	dirty := []string{"a\nb", "tab\there", "nul\x00", "del\x7f", "zero\u200bwidth", "bidi\u202e", "line\u2028sep", "para\u2029sep", "bad\xc3"}
	for _, s := range dirty {
		assert.True(t, HasControlChars(s), "%q", s)
	}
}

func TestIsPrintableASCII(t *testing.T) {
	assert.True(t, IsPrintableASCII(""))
	assert.True(t, IsPrintableASCII("Key-ID_1.~ !"))
	assert.False(t, IsPrintableASCII("é"))
	assert.False(t, IsPrintableASCII("a\tb"))
	assert.False(t, IsPrintableASCII("\x7f"))
}

package platform

import (
	"fmt"
	"strings"
)

// Values that come out of a payload — its version, and the image reference
// derived from it — end up in two places that both parse: a root shell command
// (`kubectl set image … manager=<img>`) and a hand-emitted YAML document. A
// payload is fetched over the network and, until Cloud Orbiter's signing
// ceremony, nothing authenticates it (see trust.go). So its contents are
// untrusted input and have to be validated before they reach either parser.
//
// Validating rather than only escaping is deliberate. Escaping is one missed
// call site away from an injection, and a legitimate CKP version or image
// reference has a narrow, well-known shape — so anything outside that shape is
// a broken or hostile payload either way, and refusing is more useful than
// faithfully passing it along.

// maxRefLen bounds both values. Real ones are far shorter; a huge string is
// either corruption or someone probing a buffer.
const maxRefLen = 253

// validateVersion accepts the version scalar from a payload manifest, e.g.
// "ckp-0.1.0" or "ckp-0.1.0-chennai". Letters, digits, dot, dash, underscore
// and plus only — enough for a semver with a build suffix, and nothing that
// means anything to a shell or a YAML parser.
func validateVersion(v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("payload version is empty")
	}
	if len(v) > maxRefLen {
		return fmt.Errorf("payload version is %d characters, which is not a version", len(v))
	}
	if bad, ok := firstDisallowed(v, isVersionByte); !ok {
		return fmt.Errorf("payload version %q contains %s — a version may only contain "+
			"letters, digits, '.', '-', '_' and '+'. A payload whose version says otherwise is "+
			"corrupt or crafted; ckpctl splices this into a root command and into YAML", v, bad)
	}
	return nil
}

// validateImageRef accepts an OCI reference: host[:port]/path[:tag][@digest].
// Adds '/', ':' and '@' to the version set, and nothing else — notably no
// whitespace, quotes, backticks, '$', ';', '&', '|', newline or backslash.
func validateImageRef(ref string) error {
	if strings.TrimSpace(ref) == "" {
		return fmt.Errorf("image reference is empty")
	}
	if len(ref) > maxRefLen {
		return fmt.Errorf("image reference is %d characters, which is not a reference", len(ref))
	}
	if bad, ok := firstDisallowed(ref, isImageRefByte); !ok {
		return fmt.Errorf("image reference %q contains %s — a reference may only contain "+
			"letters, digits, '.', '-', '_', '+', '/', ':' and '@'. ckpctl passes this to a "+
			"root shell, so anything else is refused rather than escaped", ref, bad)
	}
	return nil
}

func isVersionByte(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case c == '.', c == '-', c == '_', c == '+':
		return true
	}
	return false
}

func isImageRefByte(c byte) bool {
	return isVersionByte(c) || c == '/' || c == ':' || c == '@'
}

// firstDisallowed names the first offending byte for the error message, printably
// — "a newline" reads better than a mangled terminal, and a control character
// echoed raw into a log is its own small problem.
func firstDisallowed(s string, ok func(byte) bool) (string, bool) {
	for i := 0; i < len(s); i++ {
		if !ok(s[i]) {
			return describeByte(s[i]), false
		}
	}
	return "", true
}

func describeByte(c byte) string {
	switch c {
	case '\n':
		return "a newline"
	case '\r':
		return "a carriage return"
	case '\t':
		return "a tab"
	case ' ':
		return "a space"
	}
	if c < 0x20 || c == 0x7f {
		return fmt.Sprintf("a control character (0x%02x)", c)
	}
	return fmt.Sprintf("%q", string(c))
}

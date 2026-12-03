package policy

// commandChar is the class a command glob's `*` matches (one or more).
func commandChar(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	switch c {
	case '.', '_', '@', ':', '/', '=', '+', '-', ',':
		return true
	}
	return false
}

// hostChar is the class a host/login/k8s-name glob's `*` matches (zero or
// more). It is the alphabet of a host name and of a login (L7), so a deny
// `*` sees every name; the underscore is in it (svc_user, db_1).
func hostChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'
}

// globMatch matches s against pattern. `*` matches (oneOrMore ? one or more :
// zero or more) characters from class; every other pattern character must
// equal the text character. Matching is case-sensitive and against the whole
// string.
//
// Dynamic programming: prev[j] reports whether pattern[:i] matches s[:j].
func globMatch(pattern, s string, class func(byte) bool, oneOrMore bool) bool {
	// prev[j] reports whether pattern[:i] matches s[:j].
	prev := make([]bool, len(s)+1)
	prev[0] = true
	for i := 0; i < len(pattern); i++ {
		cur := make([]bool, len(s)+1)
		if pattern[i] == '*' {
			if !oneOrMore {
				cur[0] = prev[0]
			}
			for j := 1; j <= len(s); j++ {
				if oneOrMore {
					cur[j] = class(s[j-1]) && (prev[j-1] || cur[j-1])
				} else {
					cur[j] = prev[j] || (class(s[j-1]) && cur[j-1])
				}
			}
		} else {
			for j := 1; j <= len(s); j++ {
				cur[j] = prev[j-1] && pattern[i] == s[j-1]
			}
		}
		prev = cur
	}
	return prev[len(s)]
}

package policy

// MatchCommand matches a command against a command glob: `*` is one or
// more of [A-Za-z0-9._@:/=+,-], so it can never cross a space or a shell
// metacharacter.
func MatchCommand(glob, cmd string) bool {
	return globMatch(glob, cmd, commandChar, true)
}

// MatchName matches a host, login or k8s object name against a glob: `*`
// is zero or more of [a-z0-9.-].
func MatchName(glob, name string) bool {
	return globMatch(glob, name, hostChar, false)
}

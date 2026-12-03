package server

// RegistrationToken returns the raw registration token (the value the
// /setup?token= URL carries).
func (s *Server) RegistrationToken() string { return s.regToken }

// AuditFile returns the path of the audit file (for tests).
func (s *Server) AuditFile() string { return s.audit.Path() }

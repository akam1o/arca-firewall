package daemon

import "strings"

// grpcReadOnlyCommands are the CLI commands a gRPC caller may run while RBAC
// is disabled. Abbreviations resolve the same way as in ExecuteForAuthorContext.
var grpcReadOnlyCommands = []string{"help", "exit", "show", "run"}

// GRPCAuthorize is called before a gRPC command is executed. As for REST and
// the Web UI, anything other than a read-only command requires RBAC to be
// enabled; the role and token scope are then checked by the command itself.
func (e *Engine) GRPCAuthorize(author, line string) error {
	fields := strings.Fields(strings.ReplaceAll(line, "|", " | "))
	if len(fields) == 0 {
		return nil
	}
	for _, cmd := range grpcReadOnlyCommands {
		if strings.HasPrefix(cmd, fields[0]) {
			return nil
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.rbacRequiredLocked("gRPC"); err != nil {
		e.appendAuditLocked(author, fields[0], "error", redactSecrets(line)+": "+err.Error())
		return err
	}
	return nil
}

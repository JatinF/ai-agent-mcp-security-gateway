// Package sandbox authorizes shell and git commands for a repository scope.
// This is an in-process check. It is not a container runtime.
package sandbox

import (
	"strings"

	"github.com/JatinF/ai-agent-mcp-security-gateway/internal/apperr"
	"github.com/JatinF/ai-agent-mcp-security-gateway/internal/auth"
)

const AllowedRepo = "synthetic-cedar/lab"

func Authorize(claims auth.Claims, command string) error {
	if claims.Repo != "" && claims.Repo != AllowedRepo {
		return apperr.New("repo_forbidden", "credential is not scoped to this repository", 403)
	}
	lower := strings.ToLower(command)
	denied := []string{"git push", "git force", "rm -rf", "curl ", "ssh "}
	for _, token := range denied {
		if strings.Contains(lower, token) {
			return apperr.New("command_denied", "command is not allowed in the lab sandbox", 403)
		}
	}
	if strings.HasPrefix(lower, "git status") || strings.HasPrefix(lower, "git diff") || strings.HasPrefix(lower, "go test") {
		return nil
	}
	return apperr.New("command_denied", "command is not on the allow list", 403)
}

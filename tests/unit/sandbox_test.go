package unit

import (
	"testing"
	"time"

	"github.com/JatinF/ai-agent-mcp-security-gateway/internal/auth"
	"github.com/JatinF/ai-agent-mcp-security-gateway/internal/clock"
	"github.com/JatinF/ai-agent-mcp-security-gateway/internal/sandbox"
)

func TestRepoScopedShellAndGit(t *testing.T) {
	clk := clock.New(time.Now())
	issuer, err := auth.NewIssuer(clk)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := issuer.IssueScoped("SYN-AGENT-GO", auth.GatewayAudience, "SYN-TENANT-CEDAR", sandbox.AllowedRepo, "git status", 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := issuer.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Repo != sandbox.AllowedRepo {
		t.Fatalf("repo %s", claims.Repo)
	}
	if err := sandbox.Authorize(claims, "git status"); err != nil {
		t.Fatal(err)
	}
	if err := sandbox.Authorize(claims, "git push origin main"); err == nil {
		t.Fatal("expected git push deny")
	}
	wrong := claims
	wrong.Repo = "other/repo"
	if err := sandbox.Authorize(wrong, "git status"); err == nil {
		t.Fatal("expected repo deny")
	}
}

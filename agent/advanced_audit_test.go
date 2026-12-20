package agent

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestCallGraphVariantAndGitDiffAudit(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "sample-app")
	if err := os.MkdirAll(filepath.Join(repo, "src"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Global auth filter file
	_ = os.WriteFile(filepath.Join(repo, "src", "SecurityConfig.java"), []byte(`
public class SecurityConfig {
    void configure() {
        // permits /public/**, authenticates /api/**
    }
}
`), 0o644)

	// Controller -> Service -> FileUtil cross-file chain
	_ = os.WriteFile(filepath.Join(repo, "src", "ReportController.java"), []byte(`
public class ReportController {
    @Anonymous
    @GetMapping("/admin/downloadReport")
    public void downloadReport(String name) throws Exception {
        reportService.loadReportBytes(name);
    }
}
`), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "src", "ReportService.java"), []byte(`
public class ReportService {
    public void loadReportBytes(String name) throws Exception {
        fileHelper.readArchiveFile(name);
    }
}
`), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "src", "FileHelper.java"), []byte(`
public class FileHelper {
    public void readArchiveFile(String name) throws Exception {
        new FileInputStream("/var/reports/" + name);
    }
    public void readSafeFile(String name) throws Exception {
        String clean = new File("/var/reports", name).getCanonicalPath();
        new FileInputStream(clean);
    }
}
`), 0o644)

	// Test Cross-File Call Graph + Variant Analysis
	cg, err := RunCallGraphAndVariantAudit(CallGraphVariantRequest{
		AuditRoot:     root,
		RepoPath:      "sample-app",
		VariantPreset: "file_io_path",
	})
	if err != nil {
		t.Fatalf("RunCallGraphAndVariantAudit error: %v", err)
	}
	if len(cg.GlobalAuthFiles) != 1 {
		t.Fatalf("expected 1 global auth config file, got %+v", cg.GlobalAuthFiles)
	}
	if cg.ReachableChains < 1 {
		t.Fatalf("expected >=1 route-reachable cross-file chain, got %+v", cg.CallChains)
	}
	found3Hop := false
	for _, ch := range cg.CallChains {
		if ch.ReachableFromRoute && len(ch.Hops) >= 3 && ch.EntryRoute == "GET /admin/downloadReport" {
			found3Hop = true
		}
	}
	if !found3Hop {
		t.Fatalf("expected 3-hop chain ReportController -> ReportService -> FileHelper, got %+v", cg.CallChains)
	}
	if len(cg.VariantMatches) != 2 || cg.UnprotectedVariants != 1 {
		t.Fatalf("expected 2 FileInputStream variants (1 unprotected, 1 with getCanonicalPath), got total=%d unprotected=%d", len(cg.VariantMatches), cg.UnprotectedVariants)
	}

	// Initialize git repo and commit a new risky endpoint to test Git Diff incremental audit
	gitCmd := func(args ...string) {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=tester", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=tester", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	gitCmd("init")
	gitCmd("add", ".")
	gitCmd("commit", "-m", "initial")

	_ = os.WriteFile(filepath.Join(repo, "src", "ExportController.java"), []byte(`
public class ExportController {
    @PostMapping("/admin/exportSql")
    public void exportSql(String q) throws Exception {
        Runtime.getRuntime().exec(q);
    }
}
`), 0o644)
	gitCmd("add", "src/ExportController.java")
	gitCmd("commit", "-m", "add export endpoint")

	diffRes, err := RunGitDiffAudit(context.Background(), GitDiffAuditRequest{
		AuditRoot: root,
		RepoPath:  "sample-app",
		LastN:     1,
	})
	if err != nil {
		t.Fatalf("RunGitDiffAudit error: %v", err)
	}
	if !diffRes.IsGitRepo || len(diffRes.Commits) != 1 || len(diffRes.Findings) < 2 {
		t.Fatalf("expected git diff findings (NEW_ROUTE + NEW_SINK), got %+v", diffRes)
	}
}

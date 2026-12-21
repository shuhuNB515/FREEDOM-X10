package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunCodeAuditDetectsRoutesAndSinks(t *testing.T) {
	root := t.TempDir()
	repo := filepath.Join(root, "demo-oa")
	if err := os.MkdirAll(filepath.Join(repo, "src", "main", "resources"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(repo, "pom.xml"), []byte(`<project><dependency>spring-boot-starter</dependency><dependency>mybatis</dependency><dependency>fastjson</dependency></project>`), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "src", "main", "AdminController.java"), []byte(`
package com.demo;
public class AdminController {
    @Anonymous
    @GetMapping("/admin/exportFile")
    public void exportFile(String path) throws Exception {
        new FileInputStream("/data/" + path);
        Runtime.getRuntime().exec("sh -c " + path);
        JSON.parseObject(path);
    }
}
`), 0o644)
	_ = os.WriteFile(filepath.Join(repo, "src", "main", "resources", "UserMapper.xml"), []byte(`
<mapper namespace="UserMapper">
  <select id="list">SELECT * FROM users ORDER BY ${orderBy}</select>
</mapper>
`), 0o644)

	res, err := RunCodeAudit(CodeAuditRequest{
		AuditRoot: root,
		RepoPath:  "demo-oa",
	})
	if err != nil {
		t.Fatalf("RunCodeAudit error: %v", err)
	}
	if res.UnauthRoutes < 1 {
		t.Fatalf("expected >=1 unauth sensitive route, got %+v", res.Routes)
	}
	for _, cat := range []string{"SQL_INJECTION", "CMD_OR_EXPR_EXEC", "DESERIALIZATION", "FILE_PATH_TRAVERSAL"} {
		if res.SinkCounts[cat] < 1 {
			t.Fatalf("expected sink %s, got counts=%+v", cat, res.SinkCounts)
		}
	}

	// Ensure path traversal outside auditRoot is rejected
	if _, err := RunCodeAudit(CodeAuditRequest{AuditRoot: root, RepoPath: "../etc"}); err == nil {
		t.Fatal("expected traversal rejection")
	}
}

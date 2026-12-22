package agent

import (
	"net/url"
	"strings"
	"testing"
)

func TestExtractWebpackViteChunksAndScope(t *testing.T) {
	base, _ := url.Parse("https://portal.example.edu.cn/static/js/app.123456.js")
	js := `
	const p = "static/js/" + ({0:"a1b2c3d4","chunk-admin":"99887766"}[e]||e) + ".js";
	import("./views-user.abcdef12.js");
	const x = "/assets/admin-panel.99aa11.chunk.js";
	const vendor = "/static/js/chunk-vendors.112233.js";
	const external = "https://evil.other.com/assets/leak.js";
	`
	chunks := ExtractWebpackViteChunks(js, base, "example.edu.cn", 10)
	if len(chunks) == 0 {
		t.Fatalf("expected chunks to be extracted")
	}
	foundAdmin := false
	for _, c := range chunks {
		if strings.Contains(c, "evil.other.com") {
			t.Fatalf("out-of-scope chunk must not be included: %s", c)
		}
		if strings.Contains(c, "chunk-vendors") {
			t.Fatalf("vendor chunk should be filtered out: %s", c)
		}
		if strings.Contains(c, "admin") {
			foundAdmin = true
		}
	}
	if !foundAdmin {
		t.Fatalf("expected admin chunk to be prioritized/present, got: %v", chunks)
	}
}

func TestParseSourceMapSummary(t *testing.T) {
	raw := `{"version":3,"file":"app.js","sources":["webpack:///node_modules/vue/dist/vue.js","webpack:///src/api/adminUser.js","webpack:///src/views/system/export.vue"],"names":[],"mappings":"AAAA"}`
	sm, ok := ParseSourceMapSummary("https://app.example.com/static/js/app.js.map", "https://app.example.com/static/js/app.js", raw)
	if !ok || sm == nil {
		t.Fatalf("expected valid sourcemap v3 to parse")
	}
	if sm.SourceCount != 3 {
		t.Fatalf("SourceCount = %d, want 3", sm.SourceCount)
	}
	if len(sm.SampleSources) != 2 || !strings.Contains(sm.SampleSources[0], "adminUser") {
		t.Fatalf("expected app sources without node_modules, got: %v", sm.SampleSources)
	}

	if _, ok := ParseSourceMapSummary("https://app.example.com/a.map", "https://app.example.com/a.js", "<html>404</html>"); ok {
		t.Fatalf("HTML 404 must not parse as sourcemap")
	}
}

func TestExtractBasePrefixesParamsAndNucleiTags(t *testing.T) {
	js := `const service = axios.create({ baseURL: "/prod-api", timeout: 5000 });
	function getUser(params) { return request({ url: "/system/user", params: { userId, roleId, redirectUrl, filePath } }); }`

	prefixes := ExtractAPIBasePrefixes(js)
	if len(prefixes) != 1 || prefixes[0] != "/prod-api" {
		t.Fatalf("prefixes = %v, want [/prod-api]", prefixes)
	}
	params := ExtractHiddenParamHints(js)
	joined := strings.Join(params, ",")
	for _, want := range []string{"userId", "roleId", "redirectUrl", "filePath"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing expected param hint %q in %v", want, params)
		}
	}

	tags := NucleiTagsForProduct("RuoYi (若依管理系统)")
	if len(tags) == 0 || tags[0] != "ruoyi" {
		t.Fatalf("unexpected tags for RuoYi: %v", tags)
	}
	cmd := BuildSuggestedNucleiCommand(tags, "https://portal.example.com")
	if !strings.Contains(cmd, "-tags ruoyi,springboot") || !strings.Contains(cmd, "/opt/nuclei-templates") {
		t.Fatalf("unexpected nuclei command: %s", cmd)
	}
}

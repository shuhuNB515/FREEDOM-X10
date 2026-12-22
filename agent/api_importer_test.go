package agent

import (
	"context"
	"strings"
	"testing"
)

func TestImportBlackBoxAPIsHAR(t *testing.T) {
	har := `{
	  "log": {
	    "entries": [
	      {
	        "request": {
	          "method": "GET",
	          "url": "https://portal.example.edu.cn/api/v1/student/detail?studentId=1001",
	          "headers": [
	            {"name": "Cookie", "value": "JSESSIONID=demo_session_A"},
	            {"name": "X-Auth-Token", "value": "tok_demo_A"}
	          ],
	          "queryString": [{"name": "studentId"}]
	        }
	      },
	      {
	        "request": {
	          "method": "GET",
	          "url": "https://portal.example.edu.cn/static/logo.png",
	          "headers": []
	        }
	      },
	      {
	        "request": {
	          "method": "GET",
	          "url": "https://thirdparty.other.com/track",
	          "headers": [{"name": "Cookie", "value": "other=1"}]
	        }
	      }
	    ]
	  }
	}`
	res, err := ImportBlackBoxAPIs(context.Background(), APIImportRequest{
		Content:    har,
		RootDomain: "example.edu.cn",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.DetectedFormat != "har" {
		t.Fatalf("DetectedFormat = %q, want har", res.DetectedFormat)
	}
	if len(res.Endpoints) != 1 {
		t.Fatalf("expected 1 in-scope business endpoint, got %d", len(res.Endpoints))
	}
	if res.SkippedStatic != 1 || res.SkippedOutOfScope != 1 {
		t.Fatalf("skipped static=%d outOfScope=%d, want 1/1", res.SkippedStatic, res.SkippedOutOfScope)
	}
	if len(res.AuthProfiles) != 1 || !strings.Contains(res.AuthProfiles[0].HeaderText, "JSESSIONID=demo_session_A") {
		t.Fatalf("expected extracted auth profile, got %+v", res.AuthProfiles)
	}
}

func TestImportBlackBoxAPIsOpenAPIAndRawHTTPAndCurl(t *testing.T) {
	openapi := `{
	  "openapi": "3.0.1",
	  "servers": [{"url": "https://api.example.com/v1"}],
	  "paths": {
	    "/admin/users/{userId}": {
	      "get": {
	        "parameters": [{"name": "includeRoles", "in": "query"}]
	      }
	    },
	    "/files/export": {
	      "post": {}
	    }
	  }
	}`
	res, err := ImportBlackBoxAPIs(context.Background(), APIImportRequest{
		Content:    openapi,
		RootDomain: "example.com",
	})
	if err != nil {
		t.Fatalf("openapi import failed: %v", err)
	}
	if res.DetectedFormat != "openapi" || len(res.Endpoints) != 2 {
		t.Fatalf("unexpected openapi result: fmt=%s eps=%d", res.DetectedFormat, len(res.Endpoints))
	}

	rawHTTP := "GET /api/orders/detail?orderId=88 HTTP/1.1\nHost: shop.example.com\nCookie: sid=demo_raw\nAuthorization: Bearer demo_jwt\n\n"
	resRaw, err := ImportBlackBoxAPIs(context.Background(), APIImportRequest{
		Content:    rawHTTP,
		RootDomain: "example.com",
	})
	if err != nil || resRaw.DetectedFormat != "raw_http" || len(resRaw.Endpoints) != 1 || len(resRaw.AuthProfiles) != 1 {
		t.Fatalf("unexpected raw_http result: err=%v res=%+v", err, resRaw)
	}

	curlCmd := `curl 'https://shop.example.com/api/user/profile?uid=42' -H 'Authorization: Bearer demo_tok' -b 'sid=demo_cookie'`
	resCurl, err := ImportBlackBoxAPIs(context.Background(), APIImportRequest{
		Content:    curlCmd,
		RootDomain: "example.com",
	})
	if err != nil || resCurl.DetectedFormat != "curl" || len(resCurl.Endpoints) != 1 || len(resCurl.AuthProfiles) != 1 {
		t.Fatalf("unexpected curl result: err=%v res=%+v", err, resCurl)
	}

	// Verify .gov.cn hard block
	if _, err := ImportBlackBoxAPIs(context.Background(), APIImportRequest{
		Content:    "https://www.example.gov.cn/api/test",
		RootDomain: "example.gov.cn",
	}); err == nil {
		t.Fatalf("expected .gov.cn to be rejected")
	}
}

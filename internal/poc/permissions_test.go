package poc

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSandboxPermissions(t *testing.T) {
	for _, tc := range []struct{ name,failPath,body string; status int; want bool }{
		{"success","","",200,true},
		{"denied","/actions/runners","secret-body",403,false},
		{"rate limited","/actions/variables","secret-body",429,false},
		{"malformed","/pulls","{}",200,false},
		{"null list","/actions/runners","{\"total_count\":0,\"runners\":null}",200,false},
	} {
		t.Run(tc.name,func(t *testing.T){
			const repoJSON = `{"id":7,"full_name":"owner/sandbox","private":true,"visibility":"private"}`
			var calls int
			srv:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
				calls++
				if r.Method!="GET" || r.Header.Get("Authorization")!="Bearer fake-token" {t.Error("unexpected request")}
				p:=r.URL.Path
				switch p {
				case "/installation/repositories": w.Write([]byte(`{"total_count":1,"repositories":[`+repoJSON+`]}`))
				case "/repos/owner/sandbox": w.Write([]byte(repoJSON))
				default:
					if tc.failPath!="" && strings.HasSuffix(p,tc.failPath){w.WriteHeader(tc.status);w.Write([]byte(tc.body));return}
					switch p {
					case "/repos/owner/sandbox/actions/runners":w.Write([]byte(`{"total_count":0,"runners":[]}`))
					case "/repos/owner/sandbox/actions/variables":w.Write([]byte(`{"total_count":1,"variables":[{"name":"TEST","value":"secret-body"}]}`))
					case "/repos/owner/sandbox/pulls":w.Write([]byte("[]"))
					default:t.Error("unexpected endpoint");w.WriteHeader(404)
					}
				}
			}))
			defer srv.Close()
			ev,err:=checkSandboxPermissions(context.Background(),srv.Client(),srv.URL,"owner/sandbox","fake-token")
			if (err==nil)!=tc.want {t.Fatalf("unexpected result: %v",err)}
			if err!=nil && strings.Contains(err.Error(),"secret-body"){t.Fatal("response leaked")}
			if tc.want && (!ev.RunnersRead||!ev.VariablesRead||!ev.PullRequestsRead||calls!=5){t.Fatal("incomplete evidence")}
		})
	}
}

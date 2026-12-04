//go:build darwin

package service

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestHostedDarwinRegistrationCandidateLint(t *testing.T){
	if os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"||os.Getuid()==0{t.Skip("unprivileged hosted only")}
	root:=t.TempDir()
	ctx,cancel:=context.WithTimeout(context.Background(),10*time.Second)
	defer cancel()
	for _,role:=range []Role{ControllerRole,AgentRole}{
		_,raw:=disabledRegistrationCandidate(role)
		path:=filepath.Join(root,string(role)+".plist.preview")
		if err:=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}
		cmd:=exec.CommandContext(ctx,"/usr/bin/plutil","-lint",path)
		cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C"}
		if err:=cmd.Run();err!=nil{t.Fatal("native candidate lint failed",err)}
		t.Log("PASS: disabled candidate syntax only",role)
	}
}

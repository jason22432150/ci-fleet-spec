//go:build linux

package service

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Only load the generated inert units into the native offline verifier.
// No systemctl, DBus manager operation, installation or account creation.
func TestHostedSystemdPreviewVerify(t *testing.T){
	if os.Getenv("CI")!="true"||os.Getenv("GITHUB_ACTIONS")!="true"||os.Getuid()==0{t.Skip("unprivileged hosted only")}
	root:=t.TempDir()
	ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second)
	defer cancel()
	for _,role:=range []Role{ControllerRole,AgentRole}{
		name,raw:=systemdPreview(role)
		path:=filepath.Join(root,name)
		if err:=os.WriteFile(path,raw,0600);err!=nil{t.Fatal(err)}
		cmd:=exec.CommandContext(ctx,"/usr/bin/systemd-analyze","--man=no","--generators=no","--recursive-errors=no","verify",path)
		cmd.Env=[]string{"PATH=/usr/bin:/bin","LC_ALL=C","SYSTEMD_COLORS=0","SYSTEMD_PAGER=cat"}
		out,err:=cmd.CombinedOutput()
		if err!=nil{t.Fatalf("native preview verify failed: %v: %.4096s",err,out)}
		if len(out)>0{t.Logf("native verifier output: %.4096s",out)}
		t.Log("PASS: native systemd preview syntax only",role)
	}
}

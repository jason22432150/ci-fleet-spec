package service

import (
	"bytes"
	"testing"
)

func TestSystemdPreview(t *testing.T){
	for _,role:=range []Role{ControllerRole,AgentRole}{
		t.Run(string(role),func(t *testing.T){
			name,raw:=systemdPreview(role)
			if name!="cifleet-preview-"+string(role)+".service"{t.Fatal("unexpected name")}
			for _,required:=range []string{"RefuseManualStart=yes\n","ConditionPathExists=!/\n","ExecStart=/usr/bin/false\n","Restart=no\n","NoNewPrivileges=yes\n","CapabilityBoundingSet=\n","PrivateNetwork=yes\n","ProtectSystem=strict\n"}{
				if bytes.Count(raw,[]byte(required))!=1{t.Fatal("missing required preview directive",required)}
			}
			if bytes.Contains(raw,[]byte("[Install]")){t.Fatal("install section present")}
			got,err:=ReviewSystemdPreview(role,name,raw)
			if err!=nil||got!=(SystemdPreviewReview{PreviewConsistent:true}){t.Fatal("unexpected review",got,err)}
			raw[0]='!'
			_,fresh:=systemdPreview(role)
			if bytes.Equal(raw,fresh){t.Fatal("shared mutable preview")}
		})
	}
}

func TestSystemdPreviewDenials(t *testing.T){
	for _,role:=range []Role{ControllerRole,AgentRole}{
		t.Run(string(role),func(t *testing.T){
			name,raw:=systemdPreview(role)
			for _,tc:=range []struct{label,old,new string}{
				{"manual start","RefuseManualStart=yes","RefuseManualStart=no"},
				{"condition","ConditionPathExists=!/","ConditionPathExists=/"},
				{"exec","ExecStart=/usr/bin/false","ExecStart=/bin/sh"},
				{"restart","Restart=no","Restart=always"},
				{"privilege","NoNewPrivileges=yes","NoNewPrivileges=no"},
				{"capabilities","CapabilityBoundingSet=\n","CapabilityBoundingSet=CAP_SYS_ADMIN\n"},
				{"network","PrivateNetwork=yes","PrivateNetwork=no"},
				{"home","ProtectHome=yes","ProtectHome=no"},
				{"filesystem","ProtectSystem=strict","ProtectSystem=no"},
				{"extra exec","ExecStart=/usr/bin/false","ExecStart=/usr/bin/false\nExecStartPre=/bin/true"},
				{"extra trigger","[Service]","OnFailure=other.service\n[Service]"},
				{"extra install","[Service]","[Install]\nWantedBy=multi-user.target\n[Service]"},
				{"duplicate key","Restart=no","Restart=no\nRestart=always"},
				{"user","User=cifleet","User=root\n#cifleet"},
				{"whitespace","[Service]","[Service] "},
				{"line endings","\n","\r\n"},
			}{
				t.Run(tc.label,func(t *testing.T){
					bad:=bytes.Replace(raw,[]byte(tc.old),[]byte(tc.new),1)
					if bytes.Equal(raw,bad){t.Fatal("mutation did not apply")}
					got,err:=ReviewSystemdPreview(role,name,bad)
					if err!=ErrSystemdPreview||got!=(SystemdPreviewReview{}){t.Fatal("unsafe preview accepted")}
				})
			}
			for _,tc:=range []struct{role Role;name string;raw []byte}{
				{RunnerRole,name,raw},
				{role,"other.service",raw},
				{role,name,nil},
				{role,name,append(append([]byte(nil),raw...),0)},
			}{
				if got,err:=ReviewSystemdPreview(tc.role,tc.name,tc.raw);err!=ErrSystemdPreview||got!=(SystemdPreviewReview{}){t.Fatal("invalid input accepted")}
			}
		})
	}
}

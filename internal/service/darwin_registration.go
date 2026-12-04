package service

import (
	"bytes"
	"fmt"
)

// RegistrationCandidateEvidence holds inert candidate bytes, not a
// registered service. Destination must still be absent.
type RegistrationCandidateEvidence struct {
	Role Role
	Destination string
	Plist []byte
	DestinationAbsentObserved bool
	LabelUnregisteredObserved bool
	NoOverrideObserved bool
}

// InstallRegistrationEvidence is an asserted pre-registration snapshot.
// No claim is authenticated, fresh, or an instruction to call launchctl.
type InstallRegistrationEvidence struct {
	TransactionID string
	Controller []ProtectedPathEvidence
	Agent []ProtectedPathEvidence
	LaunchDaemons ProtectedPathEvidence
	Candidates []RegistrationCandidateEvidence
}

// Exact canonical XML for offline comparison only. No parser accepts
// duplicate keys, alternative encodings or additional launch triggers.
// Do not write these bytes to a service directory or register them.
func disabledRegistrationCandidate(role Role) (string,[]byte){
	var account string
	switch role{
	case ControllerRole:account="_cifleetctl"
	case AgentRole:account="_cifleetagent"
	default:return "",nil
	}
	label:="com.cifleet.service-v1."+string(role)
	root:=ProposedServiceBase+"/"+string(role)
	raw:=fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Disabled</key>
	<true/>
	<key>GroupName</key>
	<string>%s</string>
	<key>KeepAlive</key>
	<false/>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s/bin/cifleet-%s</string>
	</array>
	<key>RunAtLoad</key>
	<false/>
	<key>Umask</key>
	<integer>63</integer>
	<key>UserName</key>
	<string>%s</string>
	<key>WorkingDirectory</key>
	<string>%s/state</string>
</dict>
</plist>
`,account,label,root,role,account,root)
	return "/Library/LaunchDaemons/"+label+".plist",[]byte(raw)
}

// ReviewDisabledRegistration rechecks both staged role layouts, exact
// earlier evidence, LaunchDaemons ancestor and two disabled candidates.
// A successful review never authorizes registering or starting a service.
func(t *DarwinInstallTransaction) ReviewDisabledRegistration(revision uint64,e InstallRegistrationEvidence)(InstallTransactionStatus,error){
	if t==nil{return InstallTransactionStatus{},ErrInstallTransaction}
	t.mu.Lock();defer t.mu.Unlock()
	if !t.matches(e.TransactionID,revision,InstallPhaseReviewed){return InstallTransactionStatus{},ErrInstallTransaction}
	hold:=func()(InstallTransactionStatus,error){
		t.advance(InstallPhaseHeld)
		return InstallTransactionStatus{},ErrInstallTransaction
	}
	for _,r:=range []struct{role Role;paths []ProtectedPathEvidence}{{ControllerRole,e.Controller},{AgentRole,e.Agent}}{
		if _,err:=ReviewDarwinProtectedPaths(r.role,t.identities,t.shared,t.pins[r.role],r.paths);err!=nil{return hold()}
		for _,p:=range r.paths{
			previous,ok:=t.staged[p.Path]
			if !ok||p!=previous{return hold()}
		}
	}
	a:=e.LaunchDaemons
	found:=false
	for _,p:=range t.ancestors{
		if p.Path=="/Library/LaunchDaemons"{
			found=true
			if a!=p{return hold()}
		}
	}
	if !found||len(e.Candidates)!=2{return hold()}
	seen:=make(map[Role]bool,2)
	for _,c:=range e.Candidates{
		dest,expected:=disabledRegistrationCandidate(c.Role)
		if dest==""||seen[c.Role]||c.Destination!=dest||
			!c.DestinationAbsentObserved||!c.LabelUnregisteredObserved||!c.NoOverrideObserved||
			len(c.Plist)!=len(expected)||!bytes.Equal(c.Plist,expected){return hold()}
		seen[c.Role]=true
	}
	return t.advance(InstallPhaseRegistrationReviewed),nil
}

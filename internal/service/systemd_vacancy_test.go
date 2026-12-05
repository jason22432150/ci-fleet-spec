package service

import "testing"

func syntheticSystemdVacancy() SystemdVacancyEvidence{
	e:=SystemdVacancyEvidence{
		SystemManagerObserved:true,LookupCoverageComplete:true,
		NoUnreviewedLookupPathObserved:true,NoCustomUnitPathObserved:true,StableObservation:true,
	}
	for _,role:=range []Role{ControllerRole,AgentRole}{
		r:=SystemdRoleVacancyEvidence{
			Role:role,Unit:proposedLinuxUnit(role),NotLoadedObserved:true,
			NoPendingJobObserved:true,NoAssociatedProcessesObserved:true,
			NoAliasOrLinkedUnitObserved:true,NoIncomingActivationObserved:true,
		}
		for _,p:=range systemdVacancyPaths(role){
			r.Slots=append(r.Slots,SystemdVacantSlotEvidence{p,true,true})
		}
		e.Roles=append(e.Roles,r)
	}
	return e
}

func TestSystemdVacancyReview(t *testing.T){
	e:=syntheticSystemdVacancy()
	for _,r:=range e.Roles{
		if len(r.Slots)!=117{t.Fatal("unexpected slot count")}
	}
	e.Roles[0],e.Roles[1]=e.Roles[1],e.Roles[0]
	for i:=range e.Roles{
		slots:=e.Roles[i].Slots
		for a,b:=0,len(slots)-1;a<b;a,b=a+1,b-1{slots[a],slots[b]=slots[b],slots[a]}
	}
	got,err:=ReviewSystemdVacancy(e)
	if err!=nil||got!=(SystemdVacancyReview{VacancyConsistent:true}){t.Fatal("unexpected review",got,err)}
}

func TestSystemdVacancyRequiredScopes(t *testing.T){
	// Independent representative anchors guard against accidentally
	// omitting the major override scopes in the fixture generator.
	for _,role:=range []Role{ControllerRole,AgentRole}{
		got:=make(map[string]bool)
		for _,p:=range systemdVacancyPaths(role){got[p]=true}
		for _,root:=range []string{"/etc/systemd/system.control","/run/systemd/system.control","/run/systemd/transient","/run/systemd/generator.early","/etc/systemd/system","/etc/systemd/system.attached","/run/systemd/system","/run/systemd/system.attached","/run/systemd/generator","/usr/local/lib/systemd/system","/usr/lib/systemd/system","/lib/systemd/system","/run/systemd/generator.late"}{
			unit:="cifleet-service-v1-"+string(role)+".service"
			for _,leaf:=range []string{unit,unit+".d",unit+".wants",unit+".requires",unit+".upholds","cifleet-service-v1-.service.d","cifleet-service-.service.d","cifleet-.service.d","service.d"}{
				if !got[root+"/"+leaf]{t.Fatal("missing required scope",root,leaf)}
			}
		}
	}
}

func TestSystemdVacancyReviewDenials(t *testing.T){
	for _,tc:=range []struct{name string;change func(*SystemdVacancyEvidence)}{
		{"user manager",func(e *SystemdVacancyEvidence){e.SystemManagerObserved=false}},
		{"incomplete lookup",func(e *SystemdVacancyEvidence){e.LookupCoverageComplete=false}},
		{"unreviewed lookup",func(e *SystemdVacancyEvidence){e.NoUnreviewedLookupPathObserved=false}},
		{"custom lookup",func(e *SystemdVacancyEvidence){e.NoCustomUnitPathObserved=false}},
		{"unstable snapshot",func(e *SystemdVacancyEvidence){e.StableObservation=false}},
		{"missing role",func(e *SystemdVacancyEvidence){e.Roles=e.Roles[:1]}},
		{"duplicate role",func(e *SystemdVacancyEvidence){e.Roles[1]=e.Roles[0]}},
		{"runner role",func(e *SystemdVacancyEvidence){e.Roles[0].Role=RunnerRole}},
		{"preview name",func(e *SystemdVacancyEvidence){e.Roles[0].Unit="cifleet-preview-controller.service"}},
		{"loaded",func(e *SystemdVacancyEvidence){e.Roles[0].NotLoadedObserved=false}},
		{"pending job",func(e *SystemdVacancyEvidence){e.Roles[0].NoPendingJobObserved=false}},
		{"associated process",func(e *SystemdVacancyEvidence){e.Roles[0].NoAssociatedProcessesObserved=false}},
		{"alias or link",func(e *SystemdVacancyEvidence){e.Roles[0].NoAliasOrLinkedUnitObserved=false}},
		{"incoming activation",func(e *SystemdVacancyEvidence){e.Roles[0].NoIncomingActivationObserved=false}},
		{"missing slot",func(e *SystemdVacancyEvidence){e.Roles[0].Slots=e.Roles[0].Slots[1:]}},
		{"extra slot",func(e *SystemdVacancyEvidence){e.Roles[0].Slots=append(e.Roles[0].Slots,e.Roles[0].Slots[0])}},
		{"duplicate slot",func(e *SystemdVacancyEvidence){e.Roles[0].Slots[1]=e.Roles[0].Slots[0]}},
		{"foreign slot",func(e *SystemdVacancyEvidence){e.Roles[0].Slots[0].Path="/tmp/cifleet.service"}},
		{"unit or mask exists",func(e *SystemdVacancyEvidence){e.Roles[0].Slots[0].AbsenceObserved=false}},
		{"drop-in exists",func(e *SystemdVacancyEvidence){e.Roles[0].Slots[1].AbsenceObserved=false}},
		{"prefix drop-in exists",func(e *SystemdVacancyEvidence){e.Roles[0].Slots[5].AbsenceObserved=false}},
		{"global drop-in exists",func(e *SystemdVacancyEvidence){e.Roles[0].Slots[8].AbsenceObserved=false}},
		{"dependency link exists",func(e *SystemdVacancyEvidence){e.Roles[0].Slots[2].AbsenceObserved=false}},
		{"generator conflict",func(e *SystemdVacancyEvidence){e.Roles[0].Slots[27].AbsenceObserved=false}},
		{"unstable slot",func(e *SystemdVacancyEvidence){e.Roles[1].Slots[0].StableObservation=false}},
	}{
		t.Run(tc.name,func(t *testing.T){
			e:=syntheticSystemdVacancy();tc.change(&e)
			got,err:=ReviewSystemdVacancy(e)
			if err!=ErrSystemdVacancy||got!=(SystemdVacancyReview{}){t.Fatal("unsafe vacancy accepted")}
		})
	}
}

package main

import (
 "strings"
 "testing"
)

func TestIdleNativeGuards(t *testing.T){
 if !idleHelperPath.MatchString("/Users/cifleet/p00-runner.upu5uycy/p00-native-idle") || idleHelperPath.MatchString("/Users/user/p00-native-idle") || idleHelperPath.MatchString("/Users/cifleet/p00-runner.upu5uycy/../p00-native-idle"){t.Fatal("helper path guard")}
 for _,v:=range []string{"","a\n","a b",strings.Repeat("x",65537)}{if validIdleConfig(v){t.Fatal("bad frame accepted")}}
 if !validIdleConfig("YWJjZA=="){t.Fatal("valid opaque frame rejected")}
 if !idleExitVerified([]byte(`{"started":true,"stop_requested":true,"exited":true,"exit_zero":true}`)){t.Fatal("valid exit rejected")}
 for _,v:=range []string{`{}`,`{"started":true,"stop_requested":true,"exited":true,"exit_zero":false}`,"invalid"}{if idleExitVerified([]byte(v)){t.Fatal("incomplete exit accepted")}}
 busy:=false
 s:=restRunnerState{ID:5,Name:"test",Status:"online",Busy:&busy}
 if !onlineIdle(s,5,"test") || onlineIdle(s,6,"test"){t.Fatal("online identity guard")}
 busy=true
 if onlineIdle(s,5,"test"){t.Fatal("busy accepted")}
 s.Busy=nil
 if onlineIdle(s,5,"test"){t.Fatal("unknown busy accepted")}
}

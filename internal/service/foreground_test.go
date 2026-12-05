package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

type recordWriter struct { records chan string }
func (w recordWriter) Write(p []byte) (int,error) {
	w.records <- string(p)
	return len(p),nil
}

type badWriter struct { short bool }
func (w badWriter) Write(p []byte) (int,error) {
	if w.short { return len(p)-1,nil }
	return 0,errors.New("private-error")
}

func TestOfflineProbeLifecycle(t *testing.T) {
	ctx,cancel:=context.WithCancel(context.Background())
	defer cancel()
	w:=recordWriter{make(chan string,2)}
	done:=make(chan error,1)
	go func(){done<-RunOfflineProbe(ctx,w)}()
	select {
	case got:=<-w.records: if got!=WaitingRecord { t.Fatal("unexpected waiting state") }
	case <-time.After(3*time.Second): t.Fatal("waiting record timeout")
	}
	select {
	case <-done: t.Fatal("probe exited before cancellation")
	default:
	}
	cancel()
	select {
	case got:=<-w.records: if got!=StoppedRecord { t.Fatal("unexpected stopped state") }
	case <-time.After(3*time.Second): t.Fatal("stop record timeout")
	}
	select {
	case err:=<-done: if err!=nil { t.Fatal(err) }
	case <-time.After(3*time.Second): t.Fatal("stop timeout")
	}
}

func TestOfflineProbeRejectsInvalidStart(t *testing.T) {
	ctx,cancel:=context.WithCancel(context.Background())
	cancel()
	var out bytes.Buffer
	for _,tc:=range []struct{ctx context.Context; out io.Writer}{
		{nil,&out},{ctx,&out},{context.Background(),nil},
		{context.Background(),badWriter{}},{context.Background(),badWriter{short:true}},
	}{
		if !errors.Is(RunOfflineProbe(tc.ctx,tc.out),ErrOfflineProbe) {t.Fatal("invalid start accepted")}
	}
	if out.Len()!=0 {t.Fatal("invalid start emitted record")}
}

type stopFailureWriter struct { cancel context.CancelFunc; writes int }
func (w *stopFailureWriter) Write(p []byte)(int,error){
	w.writes++
	if w.writes==1 {w.cancel();return len(p),nil}
	return 0,errors.New("private-stop-error")
}

func TestOfflineProbeStopWriteFailure(t *testing.T) {
	ctx,cancel:=context.WithCancel(context.Background())
	defer cancel()
	w:=&stopFailureWriter{cancel:cancel}
	if err:=RunOfflineProbe(ctx,w);err!=ErrOfflineProbe||w.writes!=2{
		t.Fatal("stop failure not reported generically")
	}
}

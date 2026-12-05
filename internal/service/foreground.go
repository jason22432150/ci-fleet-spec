// Package service contains offline service lifecycle building blocks.
// Nothing here installs a service, opens a socket or authorizes a runner.
package service

import (
	"context"
	"errors"
	"io"
)

var ErrOfflineProbe = errors.New("offline service probe unavailable")

const (
	WaitingRecord = "{\"phase\":\"waiting\",\"controller_ready\":false,\"admission_allowed\":false}\n"
	StoppedRecord = "{\"phase\":\"stopped\",\"controller_ready\":false,\"admission_allowed\":false}\n"
)

func writeRecord(out io.Writer, record string) error {
	n, err := io.WriteString(out, record)
	if err != nil || n != len(record) {
		return ErrOfflineProbe
	}
	return nil
}

// RunOfflineProbe waits for cancellation without acquiring any external
// resource. Waiting is process readiness only, never Controller readiness.
// The caller owns the writer; a blocked writer is not time bounded here.
func RunOfflineProbe(ctx context.Context, out io.Writer) error {
	if ctx == nil || out == nil || ctx.Err() != nil {
		return ErrOfflineProbe
	}
	if err := writeRecord(out, WaitingRecord); err != nil {
		return err
	}
	<-ctx.Done()
	return writeRecord(out, StoppedRecord)
}

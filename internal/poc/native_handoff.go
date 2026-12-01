package poc

import (
	"errors"
	"bufio"
	"io"
)

const NativeHandoffKey = "ACTIONS_RUNNER_INPUT_JITCONFIG"
const NativeProbeValue = "ci-fleet-p00-synthetic-handoff-v1"
const maxHandoffBytes = 1 << 20

// ReadNativeHandoff consumes one bounded, opaque printable value from a pipe.
// No trimming, logging, decoding or retries. This P00 probe uses only a
// synthetic value; live credentials are not yet accepted by the CLI.
func ReadNativeHandoff(r io.Reader)(string,error){
	b,err:=io.ReadAll(io.LimitReader(r,maxHandoffBytes+1))
	if err!=nil || len(b)==0 || len(b)>maxHandoffBytes{return "",errors.New("invalid handoff length or read")}
	for _,c:=range b{
		if c<33 || c>126{return "",errors.New("invalid handoff character")}
	}
	return string(b),nil
}

// NativeRunnerEnv builds a new environment, never appending the controller
// environment. The secret is deliberately not an argument or disk file.
// Environment and process memory remain visible to privileged/same-user
// inspection; Go strings do not promise memory zeroization.
func NativeRunnerEnv(value string)[]string{
	return []string{
		"HOME=/Users/cifleet",
		"USER=cifleet",
		"LOGNAME=cifleet",
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
		NativeHandoffKey+"="+value,
	}
}

// NativeStopFrame is a fixed nonsecret control frame. EOF, malformed input
// and oversized frames are never an acknowledged stop.
const NativeStopFrame = "P00_STOP_V2\n"

func ReadNativeStop(r *bufio.Reader) bool {
	line,err:=r.ReadSlice('\n')
	return err==nil && string(line)==NativeStopFrame
}

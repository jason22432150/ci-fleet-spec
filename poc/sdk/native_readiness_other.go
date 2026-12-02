//go:build !darwin && !linux

package sdk

import (
 "context"
 "errors"
)

func InspectNativeReadiness(ctx context.Context,stage,supervisorSHA,archive string)(NativeReadiness,error){
 return NativeReadiness{},errors.New("readiness requires operator-invoked root Intel Mac")
}

//go:build !windows

package controller

import "os"

// Permission bits only; ownership and extended ACLs are not verified.
func fixturePrivateDirectory(info os.FileInfo)bool{
 return info.Mode().Perm()==0700
}

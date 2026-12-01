package poc

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
)

const RunnerVersion = "2.338.2"

// RunnerPackage is a pinned official release asset, not a promise of
// repository rollout compatibility or native execution support.
type RunnerPackage struct {
	OS string `json:"os"`
	Arch string `json:"arch"`
	Version string `json:"version"`
	Filename string `json:"filename"`
	URL string `json:"url"`
	SHA256 string `json:"sha256"`
	Size int64 `json:"size_bytes"`
}

func PinnedRunnerPackage(goos,goarch string)(RunnerPackage,error){
	p:=RunnerPackage{OS:goos,Arch:goarch,Version:RunnerVersion}
	var suffix string
	switch goos+"/"+goarch {
	case "darwin/arm64":
		suffix="osx-arm64"
		p.SHA256="25a065af409ffa317ab4d5a3b614dd15fc9c40f2172bc1b35a1b1258e919a388"
		p.Size=128748638
	case "darwin/amd64":
		suffix="osx-x64"
		p.SHA256="109fff505a34014a7e8d1acb850c33d404811102f572b8fb9788e2fff013cc49"
		p.Size=132966038
	case "linux/amd64":
		suffix="linux-x64"
		p.SHA256="baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40"
		p.Size=228071396
	case "windows/amd64":
		suffix="win-x64"
		p.SHA256="a1f17aa987fc8158bc7521d284912267a0d01b7c2c4684b33c86783b5e8221cc"
		p.Size=104210683
	default:
		return RunnerPackage{},errors.New("unsupported P00 runner platform")
	}
	ext:=".tar.gz"
	if goos=="windows"{ext=".zip"}
	p.Filename="actions-runner-"+suffix+"-"+RunnerVersion+ext
	p.URL="https://github.com/actions/runner/releases/download/v"+RunnerVersion+"/"+p.Filename
	return p,nil
}

// VerifyPinnedRunnerArchive checks a regular local file without extracting,
// executing, or sending any bytes over the network. The caller must reverify
// before using a mutable archive or stage the verified bytes privately.
func VerifyPinnedRunnerArchive(path,goos,goarch string)error{
	p,err:=PinnedRunnerPackage(goos,goarch)
	if err!=nil{return err}
	return verifyRunnerFile(path,p)
}
func verifyRunnerFile(path string,p RunnerPackage)error{
	before,err:=os.Lstat(path)
	if err!=nil || !before.Mode().IsRegular(){return errors.New("runner archive must be a regular file, not a symlink")}
	if before.Size()!=p.Size{return errors.New("runner archive size mismatch")}
	f,err:=os.Open(path)
	if err!=nil{return errors.New("runner archive open failed")}
	defer f.Close()
	opened,err:=f.Stat()
	if err!=nil || !opened.Mode().IsRegular() || !os.SameFile(before,opened) || opened.Size()!=p.Size{return errors.New("runner archive changed before verification")}
	if err:=verifyRunnerBytes(f,p);err!=nil{return err}
	after,err:=f.Stat()
	if err!=nil || after.Size()!=p.Size || !after.ModTime().Equal(opened.ModTime()){return errors.New("runner archive changed during verification")}
	current,err:=os.Lstat(path)
	if err!=nil || !current.Mode().IsRegular() || !os.SameFile(opened,current){return errors.New("runner archive path changed during verification")}
	return nil
}
func verifyRunnerBytes(r io.Reader,p RunnerPackage)error{
	digest,err:=hex.DecodeString(p.SHA256)
	if err!=nil || len(digest)!=sha256.Size || p.Size<=0 || p.Size>1<<30{return errors.New("invalid pinned package metadata")}
	h:=sha256.New()
	n,err:=io.Copy(h,io.LimitReader(r,p.Size+1))
	if err!=nil || n!=p.Size{return errors.New("runner archive size or read mismatch")}
	if hex.EncodeToString(h.Sum(nil))!=p.SHA256{return errors.New("runner archive SHA-256 mismatch")}
	return nil
}

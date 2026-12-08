package controller

import (
 "os"
 "path/filepath"
 "sync"
)

// FixtureWorkspace is a cooperative, disposable ownership reservation.
// An existing reservation is never adopted or removed. After an abnormal
// exit a new session must use a fresh workspace. Not an OS security boundary.
// Do not copy after initialization.
type FixtureWorkspace struct {
 mu sync.Mutex
 reservation *os.File
 reservationPath string
 databasePath string
 closed bool
}

// ReserveFreshFixtureWorkspace accepts only an empty, caller-owned test
// directory. It never opens an existing database or truncates a file.
// The caller must control the directory and its ancestors; Lstat and
// SameFile are not sufficient against hostile concurrent path mutation.
func ReserveFreshFixtureWorkspace(dir string)(*FixtureWorkspace,error){
 if !filepath.IsAbs(dir)||filepath.Clean(dir)!=dir||filepath.Dir(dir)==dir{return nil,ErrFixture}
 info,err:=os.Lstat(dir)
 if err!=nil||!info.IsDir()||info.Mode()&os.ModeSymlink!=0||!fixturePrivateDirectory(info){return nil,ErrFixture}
 lockPath:=filepath.Join(dir,"controller.owner")
 lock,err:=os.OpenFile(lockPath,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if err!=nil{return nil,ErrFixture}
 // Preserve the reservation after any ambiguous or failed setup.
 fail:=func()(*FixtureWorkspace,error){_ = lock.Close();return nil,ErrFixture}
 entries,err:=os.ReadDir(dir)
 if err!=nil||len(entries)!=1||entries[0].Name()!="controller.owner"{return fail()}
 current,err:=os.Lstat(dir)
 if err!=nil||!os.SameFile(info,current)||!fixturePrivateDirectory(current){return fail()}
 path:=filepath.Join(dir,"controller.db")
 db,err:=os.OpenFile(path,os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600)
 if err!=nil{return fail()}
 if err=db.Close();err!=nil{return fail()}
 if _,err=lock.WriteString("cifleet-disposable-fixture-v1\n");err!=nil{return fail()}
 if err=lock.Sync();err!=nil{return fail()}
 return &FixtureWorkspace{reservation:lock,reservationPath:lockPath,databasePath:path},nil
}

// DatabasePath is only a fixture path, never a production-open permit.
func(w *FixtureWorkspace)DatabasePath()string{
 if w==nil{return ""}
 w.mu.Lock();defer w.mu.Unlock()
 if w.closed{return ""}
 return w.databasePath
}

// Close releases the handle but deliberately retains the reservation
// and all data. This avoids stale-lock takeover and accidental cleanup.
// The owning test harness may remove its own disposable directory.
func(w *FixtureWorkspace)Close()error{
 if w==nil{return ErrFixture}
 w.mu.Lock();defer w.mu.Unlock()
 if w.closed||w.reservation==nil{return ErrFixture}
 w.closed=true
 if err:=w.reservation.Close();err!=nil{return ErrFixture}
 return nil
}

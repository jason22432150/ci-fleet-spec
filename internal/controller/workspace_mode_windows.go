package controller

import "os"

// Windows FileMode is not a DACL. The trusted disposable harness
// supplies the directory; this does not establish Windows privacy.
func fixturePrivateDirectory(info os.FileInfo)bool{return info.IsDir()}

package poc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

// This P00-only entry point deliberately targets the explicitly authorized sandbox.
const AppSandboxName = "jason22432150/ci-fleet-sandbox"
const appSandboxID int64 = 1478892166

var appIdentifier = regexp.MustCompile(`^[A-Za-z0-9_]{1,100}$`)

// CheckSandboxApp creates a short-lived metadata/admin-read installation token
// in memory and verifies the scope. It never prints or returns credentials.
func CheckSandboxApp(ctx context.Context, appID, keyPath string) (SandboxEvidence, error) {
	return withSandboxAppToken(ctx,appID,keyPath,"read",nil)
}

// WithSandboxAppWriteToken is for the explicitly approved P00 SDK exchange only.
// The callback receives a short-lived token in process memory, never stdout.
func WithSandboxAppWriteToken(ctx context.Context, appID, keyPath string, approved bool, consume func(string) error) (SandboxEvidence,error) {
	if !approved || consume==nil {return SandboxEvidence{},errors.New("explicit SDK exchange approval required")}
	return withSandboxAppToken(ctx,appID,keyPath,"write",consume)
}

// WithSandboxJobReadToken issues a separate Actions/Contents read-only token.
// No Administration permission is requested, even when installed App has it.
func WithSandboxJobReadToken(ctx context.Context,appID,keyPath string,approved bool,consume func(string)error)(SandboxEvidence,error){
 if !approved || consume==nil{return SandboxEvidence{},errors.New("explicit job-read token exchange approval required")}
 return withSandboxAppToken(ctx,appID,keyPath,"job-read",consume)
}

// WithSandboxJobDispatchToken requests only Actions write, plus GitHub's
// implicit Metadata read. No Contents or Administration permissions.
// Explicit approval is necessary but does not grant or change App permissions.
// This internal contract is not wired to a live CLI or dispatch controller.
func WithSandboxJobDispatchToken(ctx context.Context,appID,keyPath string,approved bool,consume func(string)error)(SandboxEvidence,error){
 if !approved || consume==nil{return SandboxEvidence{},errors.New("explicit job-dispatch token exchange approval required")}
 return withSandboxAppToken(ctx,appID,keyPath,"job-dispatch",consume)
}

// WithSandboxJobTokenLease is an internal P00 adapter for the fixed App.
// It exposes verified expiry only to a synchronous in-memory consumer.
// No permission change, token refresh, revocation or CLI is performed here.
func WithSandboxJobTokenLease(ctx context.Context,appID,keyPath,role string,approved bool,consume func(string,time.Time)error)(SandboxEvidence,error){
 if ctx.Err()!=nil || !approved || consume==nil || appID!="6003992" ||
  (role!="write" && role!="job-read" && role!="job-dispatch"){return SandboxEvidence{},errors.New("sandbox job token lease denied")}
 return withSandboxAppTokenLease(ctx,appID,keyPath,role,consume)
}
func withSandboxAppToken(ctx context.Context, appID, keyPath, permission string, consume func(string)error) (SandboxEvidence,error) {
 return withSandboxAppTokenLease(ctx,appID,keyPath,permission,adaptSandboxTokenConsumer(consume))
}
func adaptSandboxTokenConsumer(consume func(string)error)func(string,time.Time)error{
 if consume==nil{return nil}
 return func(value string,_ time.Time)error{return consume(value)}
}
func withSandboxAppTokenLease(ctx context.Context, appID, keyPath, permission string, consume func(string,time.Time)error) (SandboxEvidence,error) {
	if !appIdentifier.MatchString(appID) || keyPath == "" {
		return SandboxEvidence{}, errors.New("app ID and local PEM key path required")
	}
	file, err := os.Open(keyPath)
	if err != nil { return SandboxEvidence{}, errors.New("cannot open private key") }
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
		return SandboxEvidence{}, errors.New("invalid private key file")
	}
	data, err := io.ReadAll(io.LimitReader(file, 65537))
	if err != nil || len(data)>65536 {return SandboxEvidence{}, errors.New("cannot read private key")}
	jwt, err := signAppJWT(appID,data,time.Now())
	clear(data)
	if err != nil {return SandboxEvidence{},err}
	client := &http.Client{Timeout:15*time.Second,CheckRedirect:func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse}}
	return checkAppScopeWithLease(ctx,client,"https://api.github.com",jwt,time.Now(),permission,consume)
}

func signAppJWT(appID string, data []byte, now time.Time)(string,error){
	if !appIdentifier.MatchString(appID){return "",errors.New("invalid app ID")}
	block, rest:=pem.Decode(data)
	if block==nil || len(bytes.TrimSpace(rest))!=0{return "",errors.New("invalid PEM private key")}
	var key *rsa.PrivateKey
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY": key,err=x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		var k any
		k,err=x509.ParsePKCS8PrivateKey(block.Bytes)
		key,_=k.(*rsa.PrivateKey)
	default:return "",errors.New("unsupported private key")
	}
	if err!=nil || key==nil || key.N.BitLen()<2048 || key.Validate()!=nil{return "",errors.New("invalid RSA private key")}
	header:=base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims,err:=json.Marshal(struct{Issuer string `json:"iss"`; Issued int64 `json:"iat"`; Expires int64 `json:"exp"`}{appID,now.Add(-time.Minute).Unix(),now.Add(5*time.Minute).Unix()})
	if err!=nil{return "",errors.New("cannot encode JWT")}
	input:=header+"."+base64.RawURLEncoding.EncodeToString(claims)
	hash:=sha256.Sum256([]byte(input))
	sig,err:=rsa.SignPKCS1v15(rand.Reader,key,crypto.SHA256,hash[:])
	if err!=nil{return "",errors.New("cannot sign app JWT")}
	return input+"."+base64.RawURLEncoding.EncodeToString(sig),nil
}

func checkAppScope(ctx context.Context,client *http.Client,base,jwt string,now time.Time)(SandboxEvidence,error){
	return checkAppScopeWithPermission(ctx,client,base,jwt,now,"read",nil)
}

func checkAppScopeWithPermission(ctx context.Context,client *http.Client,base,jwt string,now time.Time,permission string,consume func(string)error)(SandboxEvidence,error){
 return checkAppScopeWithLease(ctx,client,base,jwt,now,permission,adaptSandboxTokenConsumer(consume))
}
func checkAppScopeWithLease(ctx context.Context,client *http.Client,base,jwt string,now time.Time,permission string,consume func(string,time.Time)error)(SandboxEvidence,error){
	requested:=map[string]string{"administration":permission}
 switch permission{
 case "job-read":requested=map[string]string{"actions":"read","contents":"read"}
 case "job-dispatch":
  if consume==nil{return SandboxEvidence{},errors.New("job-dispatch token consumer required")}
  requested=map[string]string{"actions":"write"}
 case "read","write":
 default:return SandboxEvidence{},errors.New("invalid token permission")
 }
	var install struct{
		ID int64 `json:"id"`
		Selection string `json:"repository_selection"`
		Account struct{Login string `json:"login"`} `json:"account"`
		Suspended *time.Time `json:"suspended_at"`
		Permissions map[string]string `json:"permissions"`
	}
	if err:=sandboxGET(ctx,client,base,jwt,"/repos/"+AppSandboxName+"/installation",&install);err!=nil{return SandboxEvidence{},errors.New("app not installed on sandbox or installation lookup failed")}
	if install.ID<=0 || install.Selection!="selected" || !strings.EqualFold(install.Account.Login,"jason22432150") || install.Suspended!=nil{
		return SandboxEvidence{},errors.New("installation must use selected repositories on the sandbox owner account")
	}
	// The installed permissions can lag behind the App registration until approved.
	if permission=="write" && install.Permissions["administration"]!="write" {
		return SandboxEvidence{},errors.New("sandbox installation Administration write not approved; review installed App permissions")
	}
	if permission=="job-dispatch" && install.Permissions["actions"]!="write"{
  return SandboxEvidence{},errors.New("sandbox installation Actions write not approved")
 }
 if permission=="job-read" {
 for _,k:=range []string{"actions","contents"}{if install.Permissions[k]!="read" && install.Permissions[k]!="write"{return SandboxEvidence{},fmt.Errorf("sandbox installation %s read not approved",k)}}
 }
 body,err:=json.Marshal(struct{
		Repositories []int64 `json:"repository_ids"`
		Permissions map[string]string `json:"permissions"`
	}{[]int64{appSandboxID},requested})
	if err!=nil{return SandboxEvidence{},errors.New("cannot build token request")}
	req,err:=http.NewRequestWithContext(ctx,http.MethodPost,fmt.Sprintf("%s/app/installations/%d/access_tokens",base,install.ID),bytes.NewReader(body))
	if err!=nil{return SandboxEvidence{},errors.New("cannot build token request")}
	req.Header.Set("Authorization","Bearer "+jwt)
	req.Header.Set("Accept","application/vnd.github+json")
	req.Header.Set("Content-Type","application/json")
	req.Header.Set("X-GitHub-Api-Version","2022-11-28")
	if permission=="job-dispatch"{req.GetBody=nil}
 resp,err:=client.Do(req)
	if err!=nil{return SandboxEvidence{},errors.New("installation token exchange failed")}
	defer resp.Body.Close()
	if resp.StatusCode!=http.StatusCreated{return SandboxEvidence{},fmt.Errorf("installation token exchange rejected (HTTP %d)",resp.StatusCode)}
	var token struct{
		Value string `json:"token"`
		Expires time.Time `json:"expires_at"`
		Permissions map[string]string `json:"permissions"`
	}
	raw,err:=io.ReadAll(io.LimitReader(resp.Body,(1<<20)+1))
	if err!=nil || len(raw)>1<<20 || json.Unmarshal(raw,&token)!=nil ||
		token.Value=="" || !token.Expires.After(now) || token.Expires.After(now.Add(65*time.Minute)) ||
		token.Permissions==nil {
		return SandboxEvidence{},errors.New("invalid installation token response")
	}
	for key,value:=range requested{if token.Permissions[key]!=value{return SandboxEvidence{},errors.New("invalid installation token response")}}
 if (permission=="job-read" || permission=="job-dispatch") && token.Permissions["metadata"]!="read"{return SandboxEvidence{},errors.New("invalid installation token metadata permission")}
 for key,value:=range token.Permissions{
  if key=="metadata"{if value!="read"{return SandboxEvidence{},errors.New("unexpected token permission")};continue}
  if requested[key]=="" || requested[key]!=value{return SandboxEvidence{},errors.New("unexpected token permission")}
 }
	scope,err:=checkSandbox(ctx,client,base,AppSandboxName,token.Value)
	if err!=nil{return SandboxEvidence{},err}
	var metadata repository
	if err:=sandboxGET(ctx,client,base,token.Value,"/repos/"+AppSandboxName,&metadata);err!=nil || metadata.ID!=appSandboxID || !eligible(metadata) || !strings.EqualFold(metadata.FullName,AppSandboxName){
		return SandboxEvidence{},errors.New("sandbox identity changed")
	}
	if permission=="job-dispatch" && (ctx.Err()!=nil || !token.Expires.After(time.Now())){
  return SandboxEvidence{},errors.New("job-dispatch token no longer usable")
 }
 if consume!=nil {
		if err:=consume(token.Value,token.Expires);err!=nil{return scope,errors.New("scoped SDK probe failed")}
	}
	return scope,nil
}

package updater

import (
 "archive/tar"
 "bytes"
 "compress/gzip"
 "errors"
 "fmt"
 "io"
 "os"
 "path/filepath"
)

// readBounded opens regular files only. No archive content is executed.
func readBounded(path string, max int64) ([]byte,error) {
 info,err:=os.Lstat(path)
 if err!=nil{return nil,err}
 if !info.Mode().IsRegular() || info.Size()>max{return nil,fmt.Errorf("invalid or oversized file: %s",filepath.Base(path))}
 f,err:=os.Open(path);if err!=nil{return nil,err};defer f.Close()
 data,err:=io.ReadAll(io.LimitReader(f,max+1))
 if err!=nil{return nil,err}
 if int64(len(data))>max{return nil,errors.New("file exceeds limit")}
 return data,nil
}

// LoadOffline verifies the manifest before selecting or reading any package.
func LoadOffline(dir string,pub []byte)(Manifest,Asset,[]byte,error){
 var m Manifest;var a Asset
 raw,err:=readBounded(filepath.Join(dir,"manifest.json"),1<<20);if err!=nil{return m,a,nil,err}
 sig,err:=readBounded(filepath.Join(dir,"manifest.sig"),64);if err!=nil{return m,a,nil,err}
 m,a,err=Verify(raw,sig,pub);if err!=nil{return m,a,nil,err}
 data,err:=readBounded(filepath.Join(dir,a.Name),a.Size);if err!=nil{return m,a,nil,err}
 if err=CheckPackage(a,data);err!=nil{return m,a,nil,err}
 return m,a,data,nil
}

// Extract only the explicitly supported package members. The destination must
// be a newly created private directory. Bounds apply to decompressed bytes too.
func extractPackage(dir string,data []byte,full bool)error{
 allowed:=map[string]os.FileMode{"conflux":0755,"conflux-migrator":0755}
 if full{
  allowed["conflux-updater"]=0755
  allowed["conflux-updater-supervisor"]=0755
  allowed["deployments/upgrade-updater.sh"]=0755
  allowed["deployments/systemd/conflux-updater-replace.service"]=0644
  allowed["conflux-migrator"]=0755
  allowed["deployments/install.sh"]=0755
  allowed["deployments/conflux.env"]=0644
  allowed["deployments/systemd/conflux.service"]=0644
  allowed["deployments/systemd/conflux-updater-control.service"]=0644
 }
 gz,err:=gzip.NewReader(bytes.NewReader(data));if err!=nil{return err};defer gz.Close()
 limited:=&io.LimitedReader{R:gz,N:MaxPackage+1}
 tr:=tar.NewReader(limited)
 seen:=map[string]bool{}
 for{
  h,err:=tr.Next();if err==io.EOF{break};if err!=nil{return err}
  if h.Typeflag==tar.TypeDir && (h.Name=="deployments/"||h.Name=="deployments/systemd/"||h.Name=="deployments"||h.Name=="deployments/systemd"){continue}
  mode,ok:=allowed[h.Name]
  if !ok{
   if !full && (h.Name=="conflux-updater"||h.Name=="conflux-updater-supervisor"||h.Name=="deployments/upgrade-updater.sh"||h.Name=="deployments/systemd/conflux-updater-replace.service"||h.Name=="conflux-migrator"||h.Name=="deployments/install.sh"||h.Name=="deployments/conflux.env"||h.Name=="deployments/systemd/conflux.service"||h.Name=="deployments/systemd/conflux-updater-control.service") && h.Typeflag==tar.TypeReg{
    if seen[h.Name]||h.Size<=0||h.Size>MaxPackage{return errors.New("invalid archive member")};seen[h.Name]=true;continue
   }
   return fmt.Errorf("unexpected archive member: %q",h.Name)
  }
  if seen[h.Name]||h.Typeflag!=tar.TypeReg||h.Size<=0||h.Size>MaxPackage{return errors.New("invalid archive member")}
  seen[h.Name]=true
  path:=filepath.Join(dir,h.Name)
  if err=os.MkdirAll(filepath.Dir(path),0755);err!=nil{return err}
  f,err:=os.OpenFile(path,os.O_CREATE|os.O_EXCL|os.O_WRONLY,mode);if err!=nil{return err}
  _,err=io.CopyN(f,tr,h.Size);if err==nil{err=f.Chmod(mode)};if err==nil{err=f.Sync()}
  closeErr:=f.Close();if err!=nil{return err};if closeErr!=nil{return closeErr}
 }
 // Consume the gzip trailer and reject truncated or oversized streams.
 if _,err=io.Copy(io.Discard,limited);err!=nil{return err}
 if limited.N<=0{return errors.New("expanded package exceeds limit")}
 for name:=range allowed{if name=="deployments/systemd/conflux-updater-control.service"||name=="conflux-migrator"||name=="conflux-updater-supervisor"||name=="deployments/upgrade-updater.sh"||name=="deployments/systemd/conflux-updater-replace.service"{continue};if !seen[name]{return fmt.Errorf("missing archive member: %s",name)}}
 return nil
}

// PrepareInstall creates a verified installation folder without executing any
// code from the archive or replacing an existing installation.
func PrepareInstall(dest string,a Asset,data []byte)error{
 if err:=CheckPackage(a,data);err!=nil{return err}
 if err:=os.Mkdir(dest,0700);err!=nil{return err}
 if err:=extractPackage(dest,data,true);err!=nil{os.RemoveAll(dest);return err}
 return nil
}

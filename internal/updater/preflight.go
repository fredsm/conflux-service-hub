package updater
import("bytes";"fmt";"os";"strings";"strconv";"syscall";"path/filepath";"encoding/json")
func checkUpgrade(old,next string)error{
 parse:=func(v string)([3]uint64,error){
 var a [3]uint64
 if !versionPattern.MatchString(v)||strings.Contains(v,"-"){return a,fmt.Errorf("stable version required: %s",v)}
 for i,s:=range strings.Split(v[1:],"."){n,e:=strconv.ParseUint(s,10,64);if e!=nil{return a,e};a[i]=n};return a,nil
 }
 a,e:=parse(old);if e!=nil{return e};b,e:=parse(next);if e!=nil{return e}
 for i:=range a{if b[i]>a[i]{return nil};if b[i]<a[i]{break}}
 return fmt.Errorf("candidate must be newer than current release")
}
func checkSpace(database,dest string)error{
 var need uint64=16<<20
 for _,p:=range []string{database,database+"-wal"}{s,e:=os.Stat(p);if os.IsNotExist(e)&&p!=database{continue};if e!=nil{return e};need+=uint64(s.Size())*5}
 var fs syscall.Statfs_t
 if e:=syscall.Statfs(dest,&fs);e!=nil{return e}
 if uint64(fs.Bavail)*uint64(fs.Bsize)<need{return fmt.Errorf("insufficient backup space")}
 if e:=syscall.Statfs(filepath.Dir(database),&fs);e!=nil{return e}
 if uint64(fs.Bavail)*uint64(fs.Bsize)<need{return fmt.Errorf("insufficient database activation space")}
 return nil
}
func archiveCompleted(state string)error{
 p:=filepath.Join(state,"transaction.json")
 b,e:=os.ReadFile(p);if os.IsNotExist(e){return nil};if e!=nil{return e}
 var t Transaction
 if e=json.Unmarshal(b,&t);e!=nil{return e}
 if t.Phase!="committed"&&t.Phase!="rolled-back"{return fmt.Errorf("interrupted transaction requires recovery")}
 dest:=filepath.Join(state,"updates",filepath.Base(t.Backup)+".json")
 if e=os.Link(p,dest);e!=nil{if !os.IsExist(e){return e};old,err:=os.ReadFile(dest);if err!=nil||!bytes.Equal(old,b){return fmt.Errorf("archive collision")}}
 if e=syncDir(filepath.Dir(dest));e!=nil{return e}
 if e=os.Remove(p);e!=nil{return e};return syncDir(state)
}

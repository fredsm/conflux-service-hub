package updater

import (
 "context"
 "database/sql"
 "fmt"
 "net/url"
 "os"
 "path/filepath"
 dbschema "github.com/fredsm/conflux-service-hub/internal/schema"
)

func inspect(ctx context.Context,path string)(int,error){
 u:=url.URL{Scheme:"file",Path:path,RawQuery:"mode=ro"}
 db,err:=sql.Open("sqlite",u.String());if err!=nil{return 0,err};defer db.Close()
 var schema int
 if err=db.QueryRowContext(ctx,"PRAGMA user_version").Scan(&schema);err!=nil{return 0,err}
 var integrity string
 if err=db.QueryRowContext(ctx,"PRAGMA integrity_check").Scan(&integrity);err!=nil{return 0,err}
 if integrity!="ok"{return 0,fmt.Errorf("database integrity: %s",integrity)}
 return schema,nil
}

// Backup uses SQLite's consistent snapshot operation, including committed WAL data.
// The caller must stop the service before using this snapshot for an upgrade.
func Backup(ctx context.Context,source,destination string)error{
 source,err:=filepath.Abs(source);if err!=nil{return err}
 destination,err=filepath.Abs(destination);if err!=nil{return err}
 if _,err=os.Lstat(destination);!os.IsNotExist(err){return fmt.Errorf("backup destination already exists or inaccessible")}
 schema,err:=inspect(ctx,source);if err!=nil{return err}
 if !dbschema.Supported(schema){return fmt.Errorf("unsupported source schema %d",schema)}
 dir,err:=os.MkdirTemp(filepath.Dir(destination),".backup-");if err!=nil{return err};defer os.RemoveAll(dir)
 tmp:=filepath.Join(dir,"snapshot.db")
 u:=url.URL{Scheme:"file",Path:source,RawQuery:"mode=ro"}
 db,err:=sql.Open("sqlite",u.String());if err!=nil{return err}
 _,err=db.ExecContext(ctx,"VACUUM INTO ?",tmp)
 closeErr:=db.Close()
 if err!=nil{return err};if closeErr!=nil{return closeErr}
 actual,err:=inspect(ctx,tmp);if err!=nil{return err}
 if actual!=schema{return fmt.Errorf("backup schema mismatch")}
 if err=os.Chmod(tmp,0600);err!=nil{return err}
 f,err:=os.Open(tmp);if err!=nil{return err}
 err=f.Sync();f.Close();if err!=nil{return err}
 if err=os.Link(tmp,destination);err!=nil{return err}
 return syncDir(filepath.Dir(destination))
}

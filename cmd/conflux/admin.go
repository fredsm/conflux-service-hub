package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
 "time"

	"github.com/fredsm/conflux-service-hub/internal/security"
	"github.com/fredsm/conflux-service-hub/internal/store"
	"golang.org/x/term"
)

// Only the owner of a private trusted state directory can provision or
// recover an administrator. Installed systems use the conflux service account
// via a root-authorized runuser invocation, not a root-owned database.
func localAdmin(ctx context.Context, database, username string, recover, stdin bool, minimum int) error {
 return localAdminMode(ctx,database,username,recover,stdin,minimum,false)
}
func localAdminMode(ctx context.Context, database, username string, recover, stdin bool, minimum int,requireInitialized bool) error {
	if !security.ValidUsername(username) {return errors.New("invalid administrator username")}
	dir:=filepath.Dir(database)
	info,err:=os.Stat(dir)
	if err!=nil {return err}
	stat,ok:=info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm()&0077!=0 || stat.Uid!=uint32(os.Geteuid()) {
		return errors.New("database directory must be private and owned by the invoking account")
	}
	if file,err:=os.Lstat(database);err==nil {
		st,ok:=file.Sys().(*syscall.Stat_t)
		if !ok||!file.Mode().IsRegular()||file.Mode().Perm()&0077!=0||st.Uid!=uint32(os.Geteuid()) {return errors.New("database must be a private regular file owned by the invoking account")}
	} else if !os.IsNotExist(err) || recover {return err}
	var password []byte
	if stdin {
		// Explicit noninteractive provisioning: a single password line, bounded
		// before hashing. Never accept passwords in command-line arguments.
		r:=bufio.NewReaderSize(io.LimitReader(os.Stdin,1026),1026)
		password,err=r.ReadBytes('\n')
		if err!=nil && err!=io.EOF{return err}
		password=bytes.TrimSuffix(password,[]byte("\n"))
	} else {
		if !term.IsTerminal(int(os.Stdin.Fd())) {return errors.New("terminal required; use -password-stdin for automation")}
		fmt.Fprint(os.Stderr,"Password: ")
		password,err=term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err!=nil{return err}
		fmt.Fprint(os.Stderr,"Confirm password: ")
		confirm,e:=term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		defer clear(confirm)
		if e!=nil||!bytes.Equal(password,confirm){clear(password);return errors.New("password confirmation failed")}
	}
	defer clear(password)
	if len(password)<minimum{return fmt.Errorf("password must contain at least %d bytes",minimum)}
	hash,err:=security.HashPassword(password)
	if err!=nil{return err}
	ctx,cancel:=context.WithTimeout(ctx,30*time.Second);defer cancel()
 openStore:=store.Open
 if requireInitialized {openStore=store.OpenExisting}
 s,err:=openStore(ctx,database)
	if err!=nil{return err}
	defer s.Close()
	if recover {return s.RecoverAdmin(ctx,username,hash)}
	var id [16]byte
	if _,err=rand.Read(id[:]);err!=nil{return err}
	return s.BootstrapAdmin(ctx,hex.EncodeToString(id[:]),username,hash)
}

func localSetupToken(ctx context.Context, database string) error {
	dir,err:=os.Lstat(filepath.Dir(database))
	if err!=nil{return err}
	st,ok:=dir.Sys().(*syscall.Stat_t)
	if !ok || !dir.IsDir() || dir.Mode().Perm()&0077!=0 || st.Uid!=uint32(os.Geteuid()) {return errors.New("database directory must be private and owned by the invoking account")}
	file,err:=os.Lstat(database)
	if err!=nil{return err}
	st,ok=file.Sys().(*syscall.Stat_t)
	if !ok || !file.Mode().IsRegular() || file.Mode().Perm()&0077!=0 || st.Uid!=uint32(os.Geteuid()) {return errors.New("database must be a private regular file owned by the invoking account")}
	ctx,cancel:=context.WithTimeout(ctx,30*time.Second);defer cancel()
	s,err:=store.OpenExisting(ctx,database)
	if err!=nil{return err}
	defer s.Close()
	raw,err:=s.IssueBootstrapToken(ctx,time.Now())
	if err!=nil{return err}
	fmt.Printf("Administrator setup token (expires in 30 minutes): %s\n",raw)
	return nil
}

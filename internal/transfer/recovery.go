package transfer

import (
	"context"
	"errors"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/storage"
)

// recover is called under the exclusive process spool lock, before admission.
// Never replay an uncertain filesystem mutation or remove its reservation.
func(m *Manager) recover(ctx context.Context)error{
	if e:=m.db.RecoverFileJournal(ctx,m.now());e!=nil{return e}
	uploads,e:=m.db.PendingFileUploads(ctx);if e!=nil{return e}
	for _,u:=range uploads{if e=m.recoverOne(ctx,u);e!=nil{return e}}
	names,e:=m.spool.names();if e!=nil{return e}
	for _,name:=range names{
		if e=ctx.Err();e!=nil{return e}
		if !validID(name){return storage.ErrDenied}
		known,e:=m.db.HasFileStaging(ctx,name);if e!=nil{return e}
		if !known{if e=m.spool.remove(name);e!=nil{return e}}
	}
	return nil
}

// Sweep safely expires idle retained sessions without touching active I/O.
// A future runtime owner should schedule this periodically and surface errors.
func(m *Manager) Sweep(ctx context.Context)error{
	uploads,e:=m.db.PendingFileUploads(ctx);if e!=nil{return e}
	var result error
	for _,u:=range uploads{
		if e=ctx.Err();e!=nil{return errors.Join(result,e)}
		if !terminal(u.State)&&m.now().Unix()<u.ExpiresAt{continue}
		if u.State=="committing"{continue}
		if e=m.enter(u.ID,u.Actor.FluxID,MaxActiveTransfers);e!=nil{
			if !errors.Is(e,storage.ErrBusy){return errors.Join(result,e)};continue
		}
		current,x:=m.db.FileUpload(ctx,u.ID)
		if x==nil{
			if terminal(current.State){x=m.clean(ctx,current)}else if current.State!="committing"&&m.now().Unix()>=current.ExpiresAt{x=m.stopAndClean(current,"expired")}
		}
		m.leave(u.ID)
		result=errors.Join(result,x)
	}
	return errors.Join(result,m.db.PruneFileTransfers(ctx,m.now().Add(-7*24*time.Hour)))
}

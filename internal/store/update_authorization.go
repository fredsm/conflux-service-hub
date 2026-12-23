package store

import (
	"context"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/security"
)

// AuthorizeUpdateRequest records authorization of a request, not successful
// installation. The independent updater owns the durable outcome/transaction.
func(s *Store) AuthorizeUpdateRequest(ctx context.Context,a SessionActor,action string,now time.Time)error{
	switch action{case "check","stage","install","settings","check-updater","install-updater","check-plan","install-plan":default:return ErrDenied}
	tx,e:=s.db.BeginTx(ctx,nil);if e!=nil{return e};defer tx.Rollback()
	if _,e=requireActor(ctx,tx,a,security.SystemWrite,true,now);e!=nil{return e}
	if e=audit(ctx,tx,now,"human",a.UserID,"update.request."+action,"system","success");e!=nil{return e}
	return tx.Commit()
}

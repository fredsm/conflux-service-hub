package storage

import (
	"context"
	"strings"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

// Accounting describes a trusted control-plane measurement, never a
// client-readable directory listing. Identity includes device/inode/mount;
// Device separately identifies aliases on the same kernel filesystem.
type Accounting struct {
	Identity string
	Device string
	Bytes int64
	Files int64
	FreeBytes int64
	TotalBytes int64
}

// InspectAccounting probes only a deployment-approved writable share.
// Inventory is bounded and fails closed on unsafe/unknown entries. This
// API is deliberately not exposed through management or a protocol.
func (s *Service) InspectAccounting(ctx context.Context,r Resource,sh ShareResource,inventory bool)(Accounting,error) {
	if s==nil || !connectivity.ValidID(r.ID) || r.Revision<1 || !connectivity.ValidID(sh.ID) || sh.Revision<1 ||
		!sh.Definition.Valid() || sh.Definition.StorageID!=r.ID || !sh.Definition.Writable ||
		!r.Definition.Writable || !s.writable[r.Definition.Root] {return Accounting{},ErrDenied}
	if _,err:=New(r.Definition,s.approved,s.protected);err!=nil{return Accounting{},err}
	if !s.acquireFile(r.ID,false){return Accounting{},ErrBusy};defer s.releaseFile(r.ID,false)
	f:=&fileScope{service:s,resource:r,prefix:sh.Definition.Prefix}
	return inspectAccounting(ctx,f,inventory)
}

// ProtectsTransferSpool ensures a durable spool is inside the deployment's
// explicitly excluded state tree, never in a registered content root.
func(s *Service) ProtectsTransferSpool(name string)bool{
	if s==nil{return false}
	for _,root:=range s.approved{if overlaps(root,name){return false}}
	for _,root:=range s.protected{if name!=root&&strings.HasPrefix(name,root+"/"){return true}}
	return false
}

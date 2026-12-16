package store

import (
	"context"
	"errors"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
	"github.com/fredsm/conflux-service-hub/internal/transport"
)

type UpstreamStatus struct{
	ID string `json:"id"`
	Revision int64 `json:"revision"`
	Valid bool `json:"valid"`
	Code string `json:"code"`
	CheckedAt time.Time `json:"checked_at"`
	NetworkTested bool `json:"network_tested"`
}

// UpstreamTransportStatus validates configuration and TLS material without
// resolving DNS, dialing a socket, sending credentials, or making a request.
// Literal destinations are additionally checked against the protected binds.
func(v *Vault) UpstreamTransportStatus(ctx context.Context,id string,protected []netip.AddrPort,now time.Time)(UpstreamStatus,error){
	out:=UpstreamStatus{ID:id,CheckedAt:now.UTC()}
	tx,err:=v.s.db.BeginTx(ctx,nil);if err!=nil{return out,err};defer tx.Rollback()
	t,err:=newTLSValidator(ctx,v,tx,nil,now);if err!=nil{return out,err}
	d,ok:=t.defs[id];if !ok{return out,ErrNotFound};if d.Upstream==nil{return out,connectivity.ErrInvalid}
	out.Revision=t.revisions[id]
	u:=*d.Upstream
	if len(u.AllowedCIDRs)==0{out.Code="egress_allowlist_required";return out,tx.Commit()}
	egress,err:=transport.CompileEgress(u.AllowedCIDRs,u.AllowLoopback,protected)
	if err!=nil{out.Code="invalid_egress";return out,tx.Commit()}
	origin,err:=url.Parse(u.Origin);if err!=nil{return out,connectivity.ErrInvalid}
	if ip,e:=netip.ParseAddr(origin.Hostname());e==nil{
		port:=origin.Port();if port==""{if origin.Scheme=="https"{port="443"}else{port="80"}}
		p,e:=strconv.ParseUint(port,10,16);if e!=nil||!egress.Allows(ip,uint16(p)){out.Code="egress_denied";return out,tx.Commit()}
	}
	client,err:=t.upstreamClient(ctx,id,protected)
	switch{
	case errors.Is(err,connectivity.ErrTLSMaterial)||errors.Is(err,transport.ErrTLS):out.Code="tls_material_invalid"
	case errors.Is(err,transport.ErrEgress):out.Code="invalid_egress"
	case err!=nil:return out,err
	default:client.CloseIdleConnections();out.Valid=true;out.Code="configuration_valid"
	}
	return out,tx.Commit()
}

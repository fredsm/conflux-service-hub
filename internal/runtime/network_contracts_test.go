package runtime

import (
 "errors"
 "testing"

 "github.com/fredsm/conflux-service-hub/internal/flux"
)

func TestNetworkRuntimeConfigurationOnly(t *testing.T) {
 l := NewLibrary()
 for _, id := range []string{flux.TCPProxyType, flux.UDPProxyType, flux.HTTPForwardProxyType} {
  d := flux.Definition{APIVersion:"conflux/v1alpha1", ID:"test",Name:"Network",Type:id,Runtime:flux.Embedded}
  for _, enabled := range []bool{false,true} {
   d.Enabled=enabled
   if _,err:=l.Prepare(d);!errors.Is(err,flux.ErrNetworkUnavailable){t.Fatal(id,enabled,err)}
  }
  if err:=l.Register(flux.Capability{ID:id,Name:id,Category:"Networking"},func(flux.Definition)(Instance,error){return nil,nil});err==nil{t.Fatal("generic network factory accepted",id)}
 }
}

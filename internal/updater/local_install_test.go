package updater

import "testing"

func TestLocalCoreSelection(t *testing.T){
 for _,s:=range []string{"upgrade core v0.0.7\n","upgrade all v0.0.7"}{v,e:=localCoreSelection(s);if e!=nil||v!="v0.0.7"{t.Fatalf("valid selection: %q %v",v,e)}}
 for _,s:=range []string{"fresh reset reset v0.0.7","upgrade updater v0.0.7","upgrade supervisor v0.0.7","upgrade core ../v0.0.7","upgrade core v0.0.7-dev","upgrade all v0.0.7 extra"}{if _,e:=localCoreSelection(s);e==nil{t.Fatalf("unexpected authorization: %q",s)}}
}

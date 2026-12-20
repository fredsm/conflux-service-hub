package security

import (
	"bytes"
	"testing"
	"time"
)

func TestPolicyDenyPrecedenceAndScope(t *testing.T){
	scope:=Scope{Resource:"flux:maps",Action:"read"}
	req:=AccessRequest{Scope:scope,Method:"GET"}
	allow:=PolicyDefinition{Name:"allow",Rules:[]Rule{{Effect:"allow",Scope:scope,Methods:[]string{"GET","HEAD"}}}}
	deny:=PolicyDefinition{Name:"deny",Rules:[]Rule{{Effect:"deny",Scope:scope,Methods:[]string{"GET"}}}}
	for _,policies:=range [][]PolicyDefinition{{allow,deny},{deny,allow}}{
		if d:=Evaluate(policies,req);d.Allowed||d.Reason!="explicit_deny"{t.Fatalf("deny lost: %+v",d)}
	}
	if d:=Evaluate([]PolicyDefinition{allow},req);!d.Allowed{t.Fatalf("allow failed: %+v",d)}
	req.Method="POST"
	if Evaluate([]PolicyDefinition{allow},req).Allowed{t.Fatal("method restriction ignored")}
	if Evaluate(nil,req).Allowed{t.Fatal("default allow")}
	if (Scope{Resource:"management:users",Action:"read"}).Valid()||(Scope{Resource:"management:system",Action:"write"}).Valid()||(Scope{Resource:"flux:*",Action:"read"}).Valid(){t.Fatal("unsafe scope accepted")}
	bad:=PolicyDefinition{Name:"bad",Rules:[]Rule{{Effect:"maybe",Scope:scope}}}
	if Evaluate([]PolicyDefinition{allow,bad},AccessRequest{Scope:scope,Method:"GET"}).Allowed{t.Fatal("invalid policy failed open")}
	if ValidScopes([]Scope{scope,scope}){t.Fatal("duplicate scopes accepted")}
}
func TestMachineTokenIsolationAndLimit(t *testing.T){
	raw,e:=NewClientToken();if e!=nil{t.Fatal(e)}
	hash,ok:=ClientTokenHash(raw);if !ok||len(hash)!=32{t.Fatal("invalid generated token")}
	if _,ok=TokenHash(raw);ok{t.Fatal("machine token accepted as human session")}
	human,e:=RandomToken();if e!=nil{t.Fatal(e)}
	if _,ok=ClientTokenHash(human);ok{t.Fatal("human token accepted as machine")}
	other,e:=NewClientToken();if e!=nil{t.Fatal(e)}
	otherHash,_:=ClientTokenHash(other);if bytes.Equal(hash,otherHash){t.Fatal("duplicate token")}
	l:=NewMachineLimiter();now:=time.Unix(100,0)
	for i:=0;i<120;i++{if !l.Allow(now,"peer"){t.Fatal("early limit")}}
	if l.Allow(now,"peer"){t.Fatal("peer limit bypass")}
	if !l.Allow(now.Add(time.Minute),"peer"){t.Fatal("limit did not reset")}
}

func TestPublicationScope(t *testing.T){
 scope:=Scope{Resource:"software-publication:release-one",Action:"read"}
 if !scope.Valid()|| (Scope{Resource:"software-publication:*",Action:"read"}).Valid()||(Scope{Resource:scope.Resource,Action:"write"}).Valid(){t.Fatal("publication scope validation")}
 policies:=[]PolicyDefinition{{Name:"download",Rules:[]Rule{{Effect:"allow",Scope:scope,Methods:[]string{"GET","HEAD"}}}}}
 if !Evaluate(policies,AccessRequest{Scope:scope,Method:"HEAD"}).Allowed||Evaluate(policies,AccessRequest{Scope:Scope{Resource:"software-publication:release-two",Action:"read"},Method:"GET"}).Allowed{t.Fatal("publication scope isolation")}
}

func TestSoftwareTargetScope(t *testing.T){
 scope:=Scope{Resource:"software-target:target-one",Action:"invoke"}
 if !scope.Valid()||(Scope{Resource:"software-target:*",Action:"invoke"}).Valid()||(Scope{Resource:scope.Resource,Action:"write"}).Valid(){t.Fatal("unsafe agent scope")}
 policies:=[]PolicyDefinition{{Name:"agent",Rules:[]Rule{{Effect:"allow",Scope:scope,Methods:[]string{"POST"}}}}}
 if !Evaluate(policies,AccessRequest{Scope:scope,Method:"POST"}).Allowed||Evaluate(policies,AccessRequest{Scope:Scope{Resource:"software-target:target-two",Action:"invoke"},Method:"POST"}).Allowed||Evaluate(policies,AccessRequest{Scope:scope,Method:"GET"}).Allowed{t.Fatal("agent scope escaped")}
}

package diagnostics

import (
	"sync"
	"testing"
)

func TestBoundedConcurrentJournal(t *testing.T){
	j:=New(10)
	var wg sync.WaitGroup
	for i:=0;i<50;i++{
		wg.Add(1)
		go func(){defer wg.Done();j.Record("core","test","apply",true)}()
	}
	wg.Wait()
	e:=j.Snapshot()
	if len(e)!=10||e[0].Sequence!=41||e[9].Sequence!=50{t.Fatalf("unexpected journal: %+v",e)}
	e[0].Action="changed"
	if j.Snapshot()[0].Action!="apply"{t.Fatal("snapshot aliases journal")}
}

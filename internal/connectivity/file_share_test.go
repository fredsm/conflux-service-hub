package connectivity

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestFileShareGrantBoundaries(t *testing.T) {
	s := FileShare{StorageID:"root", Writable:true, Quota:FileQuota{MaxBytes:1024, MaxFiles:10, MaxPendingBytes:512},
		Grants:[]FileGrant{
			{ClientID:"watch", Prefix:"fred/watch", Effect:"allow", Operations:[]string{FileRead,FileCreate}},
			{ClientID:"watch", Prefix:"fred/watch/private", Effect:"deny", Operations:[]string{FileRead}},
		}}
	if !s.Valid() || !s.Allows("watch","fred/watch/a",FileRead) || !s.Allows("watch","fred/watch/private/a",FileCreate) {
		t.Fatal("valid grant rejected")
	}
	for _, name := range []string{"", "fred/watch-other/a", "fred/watch/../a", "fred/watch/private/a", "fred/watch/.conflux-staging/upload", "fred/watch/a%2fb"} {
		if s.Allows("watch",name,FileRead) { t.Fatalf("allowed %q",name) }
	}
	if s.Allows("another","fred/watch/a",FileRead) || s.Allows("watch","fred/watch/a",FileDelete) { t.Fatal("unexpected grant") }
	s.Writable = false
	if s.Valid() { t.Fatal("writable configuration accepted on read-only share") }
	for _, raw := range []string{
		`{"storage_id":"root","storage_id":"other"}`,
		`{"storage_id":"root","quota":{"max_bytes":1,"max_bytes":2}}`,
		`{"storage_id":"root","grants":[{"client_id":"watch","password":"secret"}]}`,
		`{"storage_id":"root","writable":null}`,
	} {
		if json.Unmarshal([]byte(raw), &s) == nil { t.Fatalf("accepted %s", raw) }
	}
}

func TestFileShareGraph(t *testing.T) {
	root := Definition{ID:"root",Name:"Root",Kind:StorageKind,Configuration:Configuration{Storage:&Storage{Root:"/srv/storage",Writable:true}}}
	makeShare := func(id, prefix string) Definition {
		return Definition{ID:id,Name:id,Kind:FileShareKind,Configuration:Configuration{FileShare:&FileShare{
			StorageID:"root",Prefix:prefix,Writable:true,Quota:FileQuota{MaxBytes:1024,MaxFiles:10,MaxPendingBytes:512},
		}}}
	}
	share := makeShare("maps","maps")
	other := makeShare("backup","backup")
	if err := ValidateGraph([]Definition{root,share,other}); err != nil { t.Fatal(err) }
	if err := ValidateGraph([]Definition{share}); !errors.Is(err,ErrReference) { t.Fatalf("missing storage: %v",err) }
	if err := ValidateGraph([]Definition{root,share,makeShare("overlap","maps/usa")}); !errors.Is(err,ErrConflict) { t.Fatalf("overlap: %v",err) }
	root.Storage.Writable = false
	if err := ValidateGraph([]Definition{root,share}); !errors.Is(err,ErrReference) { t.Fatalf("read-only: %v",err) }
}

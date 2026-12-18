package storage

import (
	"testing"

	"github.com/fredsm/conflux-service-hub/internal/connectivity"
)

func TestFileOperationContract(t *testing.T) {
	for _,o := range []FileOperation{
		{Operation:connectivity.FileList},
		{Operation:connectivity.FileStat,Name:"maps"},
		{Operation:connectivity.FileRename,Name:"maps/a",Destination:"maps/b"},
	} {
		if !o.Valid(true) { t.Fatalf("valid operation rejected: %+v",o) }
	}
	for _,o := range []FileOperation{
		{Operation:connectivity.FileDelete},
		{Operation:connectivity.FileRename,Name:"maps/a",Destination:"../b"},
		{Operation:connectivity.FileCopy,Name:"maps/a"},
		{Operation:connectivity.FileRead,Name:"maps/a",Destination:"maps/b"},
		{Operation:connectivity.FileRead,Name:".conflux-staging/file"},
	} {
		if o.Valid(true) { t.Fatalf("invalid operation accepted: %+v",o) }
	}
	if (FileOperation{Operation:connectivity.FileCreate,Name:"maps"}).Valid(false) { t.Fatal("read-only write") }
}

package transfer

import (
	"encoding/hex"
	"os"
	"strings"

	"github.com/fredsm/conflux-service-hub/internal/storage"
)

type spool interface {
	create(string)(*os.File,error)
	open(string)(*os.File,error)
	remove(string)error
	names()([]string,error)
	available()(int64,error)
	close()error
}

func validID(id string)bool{
	if len(id)!=32||id!=strings.ToLower(id){return false};_,e:=hex.DecodeString(id);return e==nil
}

func safeAvailable(free,total int64)int64{
	if free<0||total<0||free>total{return 0}
	return max(int64(0),free-max(int64(128<<20),total/20))
}

func spoolError(e error)error{
	if os.IsNotExist(e){return storage.ErrNotFound}
	return storage.ErrUnavailable
}

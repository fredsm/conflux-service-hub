package updater

import (
 "encoding/json"
 "os"
 "path/filepath"
 "sort"
)

type History struct {
 Current string `json:"current"`
 Pending *Transaction `json:"transaction,omitempty"`
 Completed []Transaction `json:"history"`
}

// ReadHistory is available even when the core or network is unavailable.
// It exposes only transaction metadata, not credentials or database contents.
func ReadHistory(root,state string)(History,error){
 h:=History{Completed:[]Transaction{}}
 v,err:=currentVersion(root);if err!=nil{return h,err};h.Current=v
 if b,e:=readBounded(filepath.Join(state,"transaction.json"),1<<20);e==nil{
  var t Transaction;if e=json.Unmarshal(b,&t);e!=nil{return h,e};h.Pending=&t
 }else if !os.IsNotExist(e){return h,e}
 entries,err:=os.ReadDir(filepath.Join(state,"updates"));if err!=nil{return h,err}
 sort.Slice(entries,func(i,j int)bool{return entries[i].Name()>entries[j].Name()})
 for _,entry:=range entries{
  if entry.IsDir()||filepath.Ext(entry.Name())!=".json"{continue}
  b,e:=readBounded(filepath.Join(state,"updates",entry.Name()),1<<20);if e!=nil{return h,e}
  var t Transaction;if e=json.Unmarshal(b,&t);e!=nil{return h,e}
  if h.Pending!=nil&&h.Pending.Backup==t.Backup{continue}
  h.Completed=append(h.Completed,t)
  if len(h.Completed)>=100{break}
 }
 return h,nil
}

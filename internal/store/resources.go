package store

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
)

type Resource struct {
	ID string `json:"id"`
	Kind string `json:"kind"`
	Name string `json:"name"`
	Settings json.RawMessage `json:"settings,omitempty"`
}

var resourceID=regexp.MustCompile("^[a-z][a-z0-9-]{0,62}$")

func (r Resource) Validate()error{
	if !resourceID.MatchString(r.ID)||r.Name==""{return fmt.Errorf("invalid resource identity")}
	switch r.Kind{
	case "storage","cache-policy","file-share","upstream","profile","policy","pipeline","trust","secret-ref","listener","route","certificate-profile","network-endpoint","destination-policy":
	default:return fmt.Errorf("unknown resource kind")
	}
	if len(r.Settings)>0&&!json.Valid(r.Settings){return fmt.Errorf("invalid resource settings")}
	return nil
}

// PutResource registers metadata only; it never opens a path or connects to
// a network destination. Secrets must be references, not plaintext values.
func(s *Store) PutResource(ctx context.Context,r Resource)error{
	if err:=r.Validate();err!=nil{return err}
 // New network resources must use the strict managed registry.
 if r.Kind=="network-endpoint"||r.Kind=="destination-policy"{return ErrConflict}
 b,err:=json.Marshal(r)
	if err!=nil{return err}
	result,err:=s.db.ExecContext(ctx,"INSERT INTO resources(id,definition) SELECT ?,? WHERE NOT EXISTS (SELECT 1 FROM connectivity_managed WHERE id=?)",r.ID,b,r.ID)
	if err!=nil{return err};n,err:=result.RowsAffected();if err!=nil{return err};if n!=1{return ErrConflict};return nil
}

func(s *Store) Resource(ctx context.Context,id string)(Resource,error){
	var r Resource
	var b []byte
	if err:=s.db.QueryRowContext(ctx,"SELECT definition FROM resources WHERE id=?",id).Scan(&b);err!=nil{return r,err}
	if err:=json.Unmarshal(b,&r);err!=nil{return r,err}
	if r.ID!=id{return r,fmt.Errorf("invalid resource identity")}
	return r,r.Validate()
}

func(s *Store) ListResources(ctx context.Context)([]Resource,error){
	rows,err:=s.db.QueryContext(ctx,"SELECT id,definition FROM resources ORDER BY id")
	if err!=nil{return nil,err}
	defer rows.Close()
	out:=make([]Resource,0)
	for rows.Next(){
		var id string
		var b []byte
		var r Resource
		if err:=rows.Scan(&id,&b);err!=nil{return nil,err}
		if err:=json.Unmarshal(b,&r);err!=nil{return nil,err}
		if r.ID!=id{return nil,fmt.Errorf("invalid resource identity")}
		if err:=r.Validate();err!=nil{return nil,err}
		out=append(out,r)
	}
	return out,rows.Err()
}

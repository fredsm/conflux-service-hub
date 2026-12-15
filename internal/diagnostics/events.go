// Package diagnostics provides bounded, redacted lifecycle event history.
package diagnostics

import (
	"sync"
	"time"
)

type Event struct{
	Sequence uint64 `json:"sequence"`
	Time time.Time `json:"time"`
	Component string `json:"component"`
	FluxID string `json:"fluxId,omitempty"`
	Action string `json:"action"`
	Success bool `json:"success"`
}

type Journal struct{
	mu sync.Mutex
	events []Event
	limit int
	next uint64
}

func New(limit int)*Journal{
	if limit<1{limit=1}
	if limit>10000{limit=10000}
	return &Journal{limit:limit}
}

// Record accepts structured lifecycle labels, not payloads or error text.
func(j *Journal) Record(component,id,action string,success bool){
	j.mu.Lock()
	defer j.mu.Unlock()
	j.next++
	e:=Event{j.next,time.Now().UTC(),component,id,action,success}
	if len(j.events)==j.limit{
		copy(j.events,j.events[1:])
		j.events[len(j.events)-1]=e
	}else{j.events=append(j.events,e)}
}

func(j *Journal) Snapshot()[]Event{
	j.mu.Lock()
	defer j.mu.Unlock()
	return append(make([]Event,0,len(j.events)),j.events...)
}

package runtime

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/fredsm/conflux-service-hub/internal/flux"
)

type slot struct {
	instance Instance
	status Status
}

type EmbeddedExecutor struct {
	mu sync.Mutex
	library *Library
	slots map[string]*slot
}

func NewEmbedded(l *Library) *EmbeddedExecutor {
	return &EmbeddedExecutor{library:l,slots:make(map[string]*slot)}
}

var _ Executor = (*EmbeddedExecutor)(nil)

// Apply prepares a replacement before touching the old instance. If starting
// the replacement fails, attempt to restore the old instance. Report failed
// recovery rather than claiming the old revision is running.
func (e *EmbeddedExecutor) Apply(ctx context.Context,d flux.Definition,rev uint64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err:=ctx.Err();err!=nil{return err}
	if rev==0{return fmt.Errorf("revision required")}
	old:=e.slots[d.ID]
	if old!=nil && rev<=old.status.Revision{return fmt.Errorf("stale revision")}
	next,err:=e.library.Prepare(d)
	if err!=nil{return err}
	wasRunning:=old!=nil && old.status.State==flux.Running
	if old!=nil && old.status.State==flux.Failed{return fmt.Errorf("failed instance requires recovery")}
	if wasRunning {
		if err:=old.instance.Stop(ctx);err!=nil{return err}
		old.status.State=flux.Stopped
	}
	if d.Enabled {
		if err:=next.Start(ctx);err!=nil{
			if wasRunning {
				// The caller provides a bounded context; restoration gets its own deadline.
				recovery,cancel:=recoveryContext()
				defer cancel()
				if restore:=old.instance.Start(recovery);restore!=nil{
					old.status.State=flux.Failed
					old.status.Detail="replacement and recovery failed"
					return errors.Join(err,restore)
				}
				old.status.State=flux.Running
			}
			return err
		}
	}
	state:=flux.Stopped
	if d.Enabled{state=flux.Running}
	e.slots[d.ID]=&slot{instance:next,status:Status{ID:d.ID,State:state,Revision:rev}}
	return nil
}

func (e *EmbeddedExecutor) Start(ctx context.Context,id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	s:=e.slots[id]
	if s==nil{return fmt.Errorf("unknown Flux")}
	if s.status.State==flux.Running{return nil}
	if err:=ctx.Err();err!=nil{return err}
	if err:=s.instance.Start(ctx);err!=nil{
		s.status.State=flux.Failed
		s.status.Detail="start failed"
		return err
	}
	s.status.State=flux.Running
	s.status.Detail=""
	return nil
}

func (e *EmbeddedExecutor) Stop(ctx context.Context,id string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	s:=e.slots[id]
	if s==nil{return fmt.Errorf("unknown Flux")}
	if s.status.State==flux.Stopped{return nil}
	if err:=s.instance.Stop(ctx);err!=nil{return err}
	s.status.State=flux.Stopped
	s.status.Detail=""
	return nil
}

func (e *EmbeddedExecutor) Status(ctx context.Context,id string)(Status,error){
	e.mu.Lock()
	defer e.mu.Unlock()
	if err:=ctx.Err();err!=nil{return Status{},err}
	if s:=e.slots[id];s!=nil{return s.status,nil}
	return Status{},fmt.Errorf("unknown Flux")
}

func (e *EmbeddedExecutor) Close(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	var result error
	for _,s:=range e.slots {
		if s.status.State==flux.Stopped{continue}
		if err:=s.instance.Stop(ctx);err!=nil{result=errors.Join(result,err);continue}
		s.status.State=flux.Stopped
	}
	return result
}

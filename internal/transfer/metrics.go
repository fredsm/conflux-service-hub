package transfer

import (
 "context"
 "errors"
 "sync/atomic"
 "time"

 "github.com/fredsm/conflux-service-hub/internal/storage"
 "github.com/fredsm/conflux-service-hub/internal/store"
)

type protocolMetrics struct{
 starts,chunks,received,reads,sent,commits,mutations,cancels atomic.Uint64
 failures,denied,limits,conflicts,timeouts atomic.Uint64
}
type transferMetrics struct{
 protocols [3]protocolMetrics
 published,uncertain,finalizationFailures,sweepFailures atomic.Uint64
 lastSweep atomic.Int64
}

type ProtocolStatus struct{
 Protocol string `json:"protocol"`
 UploadsStarted uint64 `json:"uploads_started"`
 ChunksCheckpointed uint64 `json:"chunks_checkpointed"`
 BytesReceived uint64 `json:"bytes_received"`
 ReadCalls uint64 `json:"read_calls"`
 BytesSent uint64 `json:"bytes_sent"`
 UploadsCommitted uint64 `json:"uploads_committed"`
 MutationsCompleted uint64 `json:"mutations_completed"`
 UploadsCanceled uint64 `json:"uploads_canceled"`
 Failures uint64 `json:"failures"`
 Denied uint64 `json:"denied"`
 Limits uint64 `json:"limits"`
 Conflicts uint64 `json:"conflicts"`
 Timeouts uint64 `json:"timeouts"`
}

type RuntimeStatus struct{
 Enabled bool `json:"enabled"`
 ActiveOperations int `json:"active_operations"`
 ActiveLimit int `json:"active_limit"`
 Protocols []ProtocolStatus `json:"protocols"`
 Publications uint64 `json:"publications"`
 UncertainPublications uint64 `json:"uncertain_publications"`
 FinalizationFailures uint64 `json:"finalization_failures"`
 SweepFailures uint64 `json:"sweep_failures"`
 LastSweepAt int64 `json:"last_sweep_at,omitempty"`
 SampledAt time.Time `json:"sampled_at"`
}
func protocolIndex(protocol string)int{
 switch protocol{
 case "https":return 0
 case "sftp":return 1
 case "webdav":return 2
 default:return -1
 }
}
func(m *Manager) observe(protocol,op string,n int64,err error){
 i:=protocolIndex(protocol);if i<0{return}
 p:=&m.metrics.protocols[i]
 if op=="read"&&n>0{p.sent.Add(uint64(n))}
 if err!=nil{
  p.failures.Add(1)
  switch{
  case errors.Is(err,storage.ErrDenied),errors.Is(err,store.ErrDenied):p.denied.Add(1)
  case errors.Is(err,storage.ErrLimit),errors.Is(err,storage.ErrBusy):p.limits.Add(1)
  case errors.Is(err,storage.ErrConflict),errors.Is(err,store.ErrConflict):p.conflicts.Add(1)
  case errors.Is(err,context.DeadlineExceeded),errors.Is(err,context.Canceled):p.timeouts.Add(1)
  }
  return
 }
 switch op{
 case "start":p.starts.Add(1)
 case "chunk":p.chunks.Add(1);if n>0{p.received.Add(uint64(n))}
 case "read":p.reads.Add(1)
 case "commit":p.commits.Add(1)
 case "mutate":p.mutations.Add(1)
 case "cancel":p.cancels.Add(1)
 }
}
func(m *Manager) observePublication(out storage.MutationOutcome){
 if out.Published{m.metrics.published.Add(1)}
 if out.Uncertain{m.metrics.uncertain.Add(1)}
}

// RuntimeStatus provides a bounded, process-local snapshot. No request path,
// username, credential, upload ID, raw error or physical storage ID is emitted.
func(m *Manager) RuntimeStatus()RuntimeStatus{
 out:=RuntimeStatus{SampledAt:time.Now().UTC(),ActiveLimit:MaxActiveTransfers,Protocols:[]ProtocolStatus{}}
 if m==nil{return out}
 m.mu.Lock();out.Enabled=!m.closed;out.ActiveOperations=len(m.active);m.mu.Unlock()
 for i,protocol:=range []string{"https","sftp","webdav"}{
  p:=&m.metrics.protocols[i]
  out.Protocols=append(out.Protocols,ProtocolStatus{Protocol:protocol,UploadsStarted:p.starts.Load(),ChunksCheckpointed:p.chunks.Load(),BytesReceived:p.received.Load(),ReadCalls:p.reads.Load(),BytesSent:p.sent.Load(),UploadsCommitted:p.commits.Load(),MutationsCompleted:p.mutations.Load(),UploadsCanceled:p.cancels.Load(),Failures:p.failures.Load(),Denied:p.denied.Load(),Limits:p.limits.Load(),Conflicts:p.conflicts.Load(),Timeouts:p.timeouts.Load()})
 }
 out.Publications=m.metrics.published.Load();out.UncertainPublications=m.metrics.uncertain.Load()
 out.FinalizationFailures=m.metrics.finalizationFailures.Load();out.SweepFailures=m.metrics.sweepFailures.Load();out.LastSweepAt=m.metrics.lastSweep.Load()
 return out
}

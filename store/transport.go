package store

import (
	"github.com/rqlite/rqlite/v10/internal/clock"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hashicorp/raft"
	"github.com/rqlite/rqlite/v10/internal/rarchive/zstd"
	"github.com/rqlite/rqlite/v10/internal/rsync"
)

// Layer is the interface expected by the Store for network communication
// between nodes, which is used for Raft distributed consensus.
type Layer interface {
	net.Listener
	Dial(address string, timeout time.Duration) (net.Conn, error)
}

// Transport is the network service provided to Raft, and wraps a Listener.
type Transport struct {
	ly Layer
}

// NewTransport returns an initialized Transport.
func NewTransport(ly Layer) *Transport {
	return &Transport{
		ly: ly,
	}
}

// Dial creates a new network connection.
func (t *Transport) Dial(addr raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	return t.ly.Dial(string(addr), timeout)
}

// Accept waits for the next connection.
func (t *Transport) Accept() (net.Conn, error) {
	return t.ly.Accept()
}

// Close closes the transport
func (t *Transport) Close() error {
	return t.ly.Close()
}

// Addr returns the binding address of the transport.
func (t *Transport) Addr() net.Addr {
	return t.ly.Addr()
}

// NodeTransport is a wrapper around the Raft NetworkTransport, which allows
// custom configuration of the InstallSnapshot method.
type NodeTransport struct {
	*raft.NetworkTransport
	compressSnap bool

	aeMu                   sync.RWMutex
	appendEntriesTxHandler func(req *raft.AppendEntriesRequest) error
	appendEntriesRxHandler func(req *raft.AppendEntriesRequest) error

	// Vote gate: when a policy is installed, vote and pre-vote
	// requests from candidates the policy refuses are answered
	// directly by the transport with the vote withheld, and are
	// never handed to the Raft library. A nil policy passes every
	// request through, exactly as before.
	voteMu     sync.RWMutex
	votePolicy func(candidateID string) bool
	voteTerm   func() uint64

	// Replication progress per server, learned first-hand from
	// this node's own successful AppendEntries and InstallSnapshot
	// responses: for each peer, the highest log index the peer has
	// acknowledged. Because the Raft log is a prefix, a peer that
	// has acknowledged index N holds every entry up to N.
	// progressAt records when each peer last acknowledged
	// anything (a heartbeat response suffices), which is the
	// first-hand liveness signal for that peer.
	progMu     sync.Mutex
	progress   map[raft.ServerID]uint64
	progressAt map[raft.ServerID]time.Time

	lastAppendEntriesRxTime rsync.AtomicTime
	commandCommitIndex      atomic.Uint64
	leaderCommitIndex       atomic.Uint64

	dstCh chan raft.RPC
	srcCh <-chan raft.RPC
	done  chan struct{}

	closeOnce sync.Once
	logger    *log.Logger
}

// NewNodeTransport returns an initialized NodeTransport.
func NewNodeTransport(transport *raft.NetworkTransport, compressSnap bool) *NodeTransport {
	n := &NodeTransport{
		NetworkTransport: transport,
		compressSnap:     compressSnap,
		dstCh:            make(chan raft.RPC),
		srcCh:            transport.Consumer(),
		done:             make(chan struct{}),
		logger:           log.New(clock.LogWriter(), "[transport] ", 0),
		progress:         make(map[raft.ServerID]uint64),
		progressAt:       make(map[raft.ServerID]time.Time),
	}

	n.consume(n.dstCh, n.srcCh, n.done)
	return n
}

// LastAppendEntriesRxTime returns the last time we received an AppendEntriesRPC.
func (n *NodeTransport) LastAppendEntriesRxTime() time.Time {
	return n.lastAppendEntriesRxTime.Load()
}

// CommandCommitIndex returns the index of the latest committed log entry
// which is applied to the FSM.
func (n *NodeTransport) CommandCommitIndex() uint64 {
	return n.commandCommitIndex.Load()
}

// LeaderCommitIndex returns the index of the latest committed log entry
// which is known to be replicated to the majority of the cluster. This value
// is monotonically increasing. It will never return a value lower than a value
// it returned previously.
func (n *NodeTransport) LeaderCommitIndex() uint64 {
	return n.leaderCommitIndex.Load()
}

// SetAppendEntriesTxHandler sets a callback that is called anytime the NodeTransport
// is used to send an AppendEntries request. The handler is called *before* the request
// is handed off to the Raft library.
func (n *NodeTransport) SetAppendEntriesTxHandler(cb func(req *raft.AppendEntriesRequest) error) {
	n.aeMu.Lock()
	defer n.aeMu.Unlock()
	n.appendEntriesTxHandler = cb
}

// SetAppendEntriesRxHandler sets a callback that is called anytime the NodeTransport
// receives an AppendEntries request. The handler is called *before* the request
// is handed off to the Raft library.
func (n *NodeTransport) SetAppendEntriesRxHandler(cb func(req *raft.AppendEntriesRequest) error) {
	n.aeMu.Lock()
	defer n.aeMu.Unlock()
	n.appendEntriesRxHandler = cb
}

// SetVotePolicy installs the vote gate. policy is consulted for
// every incoming vote and pre-vote request with the candidate's
// server ID; when it returns false the transport answers the
// request itself with the vote withheld (carrying the term from
// termFn) and does not forward the request to the Raft library.
// A nil policy removes the gate.
func (n *NodeTransport) SetVotePolicy(policy func(candidateID string) bool, termFn func() uint64) {
	n.voteMu.Lock()
	defer n.voteMu.Unlock()
	n.votePolicy = policy
	n.voteTerm = termFn
}

// voteRefused reports whether the installed vote policy refuses
// the given candidate, and the term to answer with.
func (n *NodeTransport) voteRefused(candidateID string) (bool, uint64) {
	n.voteMu.RLock()
	defer n.voteMu.RUnlock()
	if n.votePolicy == nil || n.votePolicy(candidateID) {
		return false, 0
	}
	var term uint64
	if n.voteTerm != nil {
		term = n.voteTerm()
	}
	return true, term
}

// PeerProgress returns the highest log index the given peer has
// acknowledged to this node through AppendEntries or
// InstallSnapshot responses, and whether any acknowledgement has
// been recorded.
func (n *NodeTransport) PeerProgress(id raft.ServerID) (uint64, bool) {
	n.progMu.Lock()
	defer n.progMu.Unlock()
	idx, ok := n.progress[id]
	return idx, ok
}

// PeerProgressAt returns the peer's acknowledged log index, the
// time of its most recent acknowledgement of anything (a
// heartbeat response refreshes it), and whether any
// acknowledgement has been recorded. The timestamp is the
// liveness signal: a peer that has stopped acknowledging stops
// being live once the timestamp ages out.
func (n *NodeTransport) PeerProgressAt(id raft.ServerID) (uint64, time.Time, bool) {
	n.progMu.Lock()
	defer n.progMu.Unlock()
	at, ok := n.progressAt[id]
	return n.progress[id], at, ok
}

func (n *NodeTransport) recordProgress(id raft.ServerID, idx uint64) {
	n.progMu.Lock()
	defer n.progMu.Unlock()
	n.progressAt[id] = time.Now()
	if idx > n.progress[id] {
		n.progress[id] = idx
	}
}

// Close closes the transport
func (n *NodeTransport) Close() error {
	var err error
	n.closeOnce.Do(func() {
		close(n.done)
		if n.NetworkTransport == nil {
			return
		}
		n.NetworkTransport.CloseStreams()
		err = n.NetworkTransport.Close()
	})
	return err
}

// InstallSnapshot is used to push a snapshot down to a follower. The data is read from
// the ReadCloser and streamed to the client.
func (n *NodeTransport) InstallSnapshot(id raft.ServerID, target raft.ServerAddress, args *raft.InstallSnapshotRequest,
	resp *raft.InstallSnapshotResponse, data io.Reader) error {
	r := data
	if n.compressSnap {
		zstdData, err := zstd.NewCompressor(data, args.Size, zstd.DefaultBufferSize)
		if err != nil {
			return err
		}
		r = zstdData
		defer zstdData.Close()
	}
	err := n.NetworkTransport.InstallSnapshot(id, target, args, resp, r)
	if err == nil && resp.Success {
		n.recordProgress(id, args.LastLogIndex)
	}
	return err
}

// AppendEntries sends the appropriate RPC to the target node.
func (n *NodeTransport) AppendEntries(id raft.ServerID, target raft.ServerAddress, args *raft.AppendEntriesRequest, resp *raft.AppendEntriesResponse) error {
	n.aeMu.RLock()
	defer n.aeMu.RUnlock()
	if n.appendEntriesTxHandler != nil {
		if err := n.appendEntriesTxHandler(args); err != nil {
			return err
		}
	}
	err := n.NetworkTransport.AppendEntries(id, target, args, resp)
	if err == nil && resp.Success {
		n.recordProgress(id, args.PrevLogEntry+uint64(len(args.Entries)))
	}
	return err
}

// AppendEntriesPipeline wraps the network transport's pipeline
// so replication progress is recorded from pipeline responses
// too: once a follower is synchronised, Raft replicates through
// the pipeline and the synchronous AppendEntries path stops
// being used, so progress must be learned here as well.
func (n *NodeTransport) AppendEntriesPipeline(id raft.ServerID, target raft.ServerAddress) (raft.AppendPipeline, error) {
	p, err := n.NetworkTransport.AppendEntriesPipeline(id, target)
	if err != nil {
		return nil, err
	}
	w := &progressPipeline{AppendPipeline: p, ch: make(chan raft.AppendFuture)}
	go func() {
		defer close(w.ch)
		for f := range p.Consumer() {
			if f.Error() == nil {
				if resp, req := f.Response(), f.Request(); resp != nil && resp.Success && req != nil {
					n.recordProgress(id, req.PrevLogEntry+uint64(len(req.Entries)))
				}
			}
			w.ch <- f
		}
	}()
	return w, nil
}

// progressPipeline is an AppendPipeline whose consumer channel
// passes through the recording goroutine in AppendEntriesPipeline.
type progressPipeline struct {
	raft.AppendPipeline
	ch chan raft.AppendFuture
}

// Consumer returns the channel of response futures, with
// replication progress recorded as each future passes.
func (p *progressPipeline) Consumer() <-chan raft.AppendFuture { return p.ch }

// Consumer returns a channel of RPC requests to be consumed.
func (n *NodeTransport) Consumer() <-chan raft.RPC {
	return n.dstCh
}

// Stats returns the current stats of the transport.
func (n *NodeTransport) Stats() map[string]any {
	return map[string]any{
		"last_append_entries_rx_time": n.LastAppendEntriesRxTime(),
		"command_commit_index":        n.CommandCommitIndex(),
		"leader_commit_index":         n.LeaderCommitIndex(),
		"compress_snap":               n.compressSnap,
	}
}

func (n *NodeTransport) consume(dstCh chan raft.RPC, srcCh <-chan raft.RPC, done chan struct{}) {
	go func() {
		for {
			select {
			case <-n.done:
				return
			case rpc := <-srcCh:
				switch cmd := rpc.Command.(type) {
				case *raft.RequestVoteRequest:
					if refused, term := n.voteRefused(string(cmd.ID)); refused {
						n.logger.Printf("vote refused for candidate %s by installed vote policy", cmd.ID)
						rpc.Respond(&raft.RequestVoteResponse{Term: term, Granted: false}, nil)
						continue
					}
				case *raft.RequestPreVoteRequest:
					if refused, term := n.voteRefused(string(cmd.ID)); refused {
						n.logger.Printf("pre-vote refused for candidate %s by installed vote policy", cmd.ID)
						rpc.Respond(&raft.RequestPreVoteResponse{Term: term, Granted: false}, nil)
						continue
					}
				case *raft.InstallSnapshotRequest:
					if rpc.Reader != nil && n.compressSnap {
						rpc.Reader = zstd.NewDecompressor(rpc.Reader)
					}
				case *raft.AppendEntriesRequest:
					n.lastAppendEntriesRxTime.Store(time.Now())

					n.aeMu.RLock()
					handler := n.appendEntriesRxHandler
					n.aeMu.RUnlock()
					if handler != nil {
						if err := handler(cmd); err != nil {
							n.logger.Printf("AppendEntriesRxHandler error: %v", err)
						}
					}
					for _, e := range cmd.Entries {
						if e.Type == raft.LogCommand {
							n.commandCommitIndex.Store(e.Index)
						}
					}
					if cmd.LeaderCommitIndex > n.leaderCommitIndex.Load() {
						// There is a small window where a newly elected Leader's internal state can make the commit
						// index it sends be less than a commit index this node received from the previous leader.
						// It's not a safety issue as logs are always correct underneath. The Raft library has
						// the same checks internally.
						n.leaderCommitIndex.Store(cmd.LeaderCommitIndex)
					}
				case *raft.TimeoutNowRequest:
					n.logger.Printf("TimeoutNowRequest received on this node (%s) from node %s at %s",
						n.LocalAddr(), cmd.ID, cmd.Addr)
				}
				select {
				case dstCh <- rpc:
				case <-done:
					return
				}
			}
		}
	}()
}

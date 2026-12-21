// Package bus serves the BridgeService API (infra-bootstrap ADR-0060 §2, §4):
// Publish, head-of-line Subscribe with Ack/Nack, and Replay.
package bus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/MohammadBnei/ukubi-bridge/internal/auth"
	"github.com/MohammadBnei/ukubi-bridge/internal/contract"
	"github.com/MohammadBnei/ukubi-bridge/internal/event"
	"github.com/MohammadBnei/ukubi-bridge/internal/metrics"
	"github.com/MohammadBnei/ukubi-bridge/internal/store"
	bridgev1 "github.com/MohammadBnei/ukubi-bridge/proto/gen/go/bridge/v1"
	"github.com/MohammadBnei/ukubi-bridge/proto/gen/go/bridge/v1/bridgev1connect"
)

// Tunables; tests shrink them.
var (
	MaxAttempts = 5                // Nacks before an event is dead-lettered
	RetryBase   = time.Second      // backoff after Nack n is RetryBase << (n-1)
	PollEvery   = 30 * time.Second // fallback when a NOTIFY is missed
	// TagGrace is how long a System-filtered stream holds an untagged event
	// for its tag before it gaps it (BRIDGE_TAG_GRACE).
	TagGrace = 60 * time.Second
)

// optIn is the resolutions a System filter may accept besides applied.
var optIn = []string{"tracked", "placement", "manager"}

// Tag limits: a batch fans out to every live stream's Match.
const (
	maxTags     = 1000
	maxTagField = 256 // bytes, system and registry_version
)

// Client is one BRIDGE_API_CLIENTS entry, keyed by its authentik username
// (infra-bootstrap ADR-0066 §1). It holds permissions only, no secret.
type Client struct {
	Name string `json:"-"`
	// SA is "<namespace>:<serviceaccount>": a projected service account token
	// of that account signs in as this row (plan M3). One row per account.
	SA           string   `json:"sa"`
	Kind         string   `json:"kind"`          // actor stamped on its events; default machine
	PublishTypes []string `json:"publish_types"` // type prefixes it may publish
	// Subject prefixes it may publish on; "" allows any. Keeps an app off
	// threads it does not own, e.g. github/... PRs (parking is per subject).
	PublishSubjects []string `json:"publish_subjects"`
	// What it may read: one subscription's whole filter must fit one rule
	// (ADR-0066 §2). privileged never widens it.
	Subscribe  []Rule `json:"subscribe"`
	Privileged bool   `json:"privileged"` // may set actor, actor_trusted, hops, causation_id (never thread_owned, a GitHub fact)
	// Tag: may attach System tags (the Tag RPC). It reads nothing more for it.
	Tag bool `json:"tag"`
}

// Rule pairs type prefixes with subject prefixes; subject "" allows any.
type Rule struct {
	Types    []string `json:"types"`
	Subjects []string `json:"subjects"`
}

// PrivilegedClient is the only client that may be privileged: agent-fleet core.
const PrivilegedClient = "bridge-core"

// PrivilegedSA is the only sa the privileged row may have: core's own account (plan M3). The bridge cannot tell who
// may run a pod as it; that is B2's admission policy, which refuses provisioner pods on it. Set it only once that
// policy is live.
const PrivilegedSA = "agent-fleet:bridge-core"

// ParseClients reads BRIDGE_API_CLIENTS: {"<username>": {kind, publish_types, publish_subjects, subscribe, privileged, tag}}.
func ParseClients(js string) (map[string]Client, error) {
	clients := map[string]Client{}
	if js == "" {
		return clients, nil
	}
	// Unknown fields are refused: a leftover token_sha256 or a typo in
	// "subscribe" would otherwise be dropped silently.
	dec := json.NewDecoder(strings.NewReader(js))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&clients); err != nil {
		return nil, fmt.Errorf("BRIDGE_API_CLIENTS: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("BRIDGE_API_CLIENTS: data after the client table")
	}
	bySA := map[string]string{}
	for name, c := range clients {
		if c.SA != "" {
			if !saName.MatchString(c.SA) {
				return nil, fmt.Errorf("BRIDGE_API_CLIENTS: %s: sa %q is not <namespace>:<serviceaccount>", name, c.SA)
			}
			// default is every pod's account unless it names one: shared, so it proves nothing.
			if strings.HasSuffix(c.SA, ":default") {
				return nil, fmt.Errorf("BRIDGE_API_CLIENTS: %s: sa %q is a namespace's shared default account", name, c.SA)
			}
			if c.Privileged && c.SA != PrivilegedSA {
				return nil, fmt.Errorf("BRIDGE_API_CLIENTS: %s: a privileged row's sa must be %s", name, PrivilegedSA)
			}
			if other, dup := bySA[c.SA]; dup {
				return nil, fmt.Errorf("BRIDGE_API_CLIENTS: %s and %s share sa %q", min(name, other), max(name, other), c.SA)
			}
			bySA[c.SA] = name
		}
		if name == "" || strings.Contains(name, "/") {
			return nil, fmt.Errorf("BRIDGE_API_CLIENTS: bad client name %q", name)
		}
		if c.Privileged && name != PrivilegedClient {
			return nil, fmt.Errorf("BRIDGE_API_CLIENTS: %s: only %s may be privileged", name, PrivilegedClient)
		}
		if c.Kind == "" {
			c.Kind = event.ActorMachine
		}
		if !validActor(c.Kind) {
			return nil, fmt.Errorf("BRIDGE_API_CLIENTS: %s: unknown kind %q", name, c.Kind)
		}
		if err := typePrefixes(c.PublishTypes); err != nil {
			return nil, fmt.Errorf("BRIDGE_API_CLIENTS: %s: publish_types: %w", name, err)
		}
		// A client named like a built-in flow would merge its series into that flow.
		if len(c.PublishTypes) > 0 && metrics.Builtin(name) {
			return nil, fmt.Errorf("BRIDGE_API_CLIENTS: %s is a built-in flow name", name)
		}
		if err := subjectPrefixes(c.PublishSubjects); err != nil {
			return nil, fmt.Errorf("BRIDGE_API_CLIENTS: %s: publish_subjects: %w", name, err)
		}
		for i, r := range c.Subscribe {
			if len(r.Types) == 0 || len(r.Subjects) == 0 {
				return nil, fmt.Errorf("BRIDGE_API_CLIENTS: %s: subscribe rule %d needs types and subjects", name, i)
			}
			if err := typePrefixes(r.Types); err != nil {
				return nil, fmt.Errorf("BRIDGE_API_CLIENTS: %s: subscribe rule %d: %w", name, i, err)
			}
			if err := subjectPrefixes(r.Subjects); err != nil {
				return nil, fmt.Errorf("BRIDGE_API_CLIENTS: %s: subscribe rule %d: %w", name, i, err)
			}
		}
		c.Name = name
		clients[name] = c
	}
	return clients, nil
}

// saName is a namespace (DNS label) and a service account name (DNS subdomain).
// ponytail: shape only, no length caps; Kubernetes never issues a longer one.
var saName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?:[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

// typePrefixes: written with their final dot, so a name never matches a
// longer one by accident (dev.bnei.game. is not dev.bnei.gamex).
func typePrefixes(ps []string) error {
	for _, p := range ps {
		if !strings.HasSuffix(p, ".") {
			return fmt.Errorf("type prefix %q must end with a dot", p)
		}
	}
	return nil
}

// subjectPrefixes: "" (any subject) or ending with a slash, for the same
// reason (fleet/client/game/ is not fleet/client/gameother/).
func subjectPrefixes(ps []string) error {
	for _, p := range ps {
		if p != "" && !strings.HasSuffix(p, "/") {
			return fmt.Errorf("subject prefix %q must end with a slash", p)
		}
	}
	return nil
}

// covers: rule r admits a subscription asking for types and subjects. Every
// requested type starts with one of r's type prefixes; every subject glob's
// literal head (up to its first * or ?) starts with one of r's subject
// prefixes. An empty request list matches everything, so it is admitted only
// where r allows everything: never for types, for subjects only with "".
func covers(r Rule, types, subjects []string) bool {
	if len(types) == 0 {
		return false
	}
	for _, t := range types {
		if !slices.ContainsFunc(r.Types, func(p string) bool { return strings.HasPrefix(t, p) }) {
			return false
		}
	}
	if slices.Contains(r.Subjects, "") {
		return true
	}
	if len(subjects) == 0 {
		return false
	}
	for _, g := range subjects {
		head := g
		if i := strings.IndexAny(g, "*?"); i >= 0 {
			head = g[:i]
		}
		if !slices.ContainsFunc(r.Subjects, func(p string) bool { return strings.HasPrefix(head, p) }) {
			return false
		}
	}
	return true
}

func (c Client) mayRead(types, subjects []string) bool {
	return slices.ContainsFunc(c.Subscribe, func(r Rule) bool { return covers(r, types, subjects) })
}

func validActor(a string) bool {
	return slices.Contains([]string{event.ActorHuman, event.ActorBot, event.ActorAgent, event.ActorMachine}, a)
}

// Verifier checks a bearer token and returns who it names (auth.Tokens in production).
type Verifier interface {
	Verify(raw string) (auth.Identity, error)
}

type Server struct {
	st      *store.Store
	clients map[string]Client
	bySA    map[string]string // "<ns>:<sa>" -> client name; ParseClients keeps it one to one
	tokens  Verifier

	mu      sync.Mutex
	live    map[string]*stream // subscription name -> its one active Subscribe
	sentGap map[string]int64   // subscription name -> the last gap version a stream sent it
}

// stream is one Subscribe call. inflight is the event awaiting Ack/Nack, Seq 0 if none.
type stream struct {
	cancel   context.CancelCauseFunc
	inflight event.Event
	done     chan outcome // buffered 1: written once per claimed delivery
}

type outcome struct {
	advanced bool          // the cursor moved past the in-flight event
	delay    time.Duration // wait before the next delivery
}

func New(st *store.Store, clients map[string]Client, tokens Verifier) *Server {
	bySA := map[string]string{}
	for name, c := range clients {
		if c.SA != "" {
			bySA[c.SA] = name
		}
	}
	return &Server{st: st, clients: clients, bySA: bySA, tokens: tokens, live: map[string]*stream{}, sentGap: map[string]int64{}}
}

// Handler mounts the service on a mux, with ics inside the key fallback (standard §6: the fallback is outermost, so
// it also keys what an interceptor returns; a tracing span sees the handler's error before it is keyed).
func (s *Server) Handler(ics ...connect.Interceptor) (string, http.Handler) {
	return bridgev1connect.NewBridgeServiceHandler(s, withInterceptors(ics...), connect.WithReadMaxBytes(maxRequest))
}

// maxRequest caps one request message, after decompression; same as a webhook body (cmd/bridge).
const maxRequest = 2 << 20

// errGapped ends a stream whose subscription a deletion run gapped (events it
// had not acked are gone); errReplaced one a reconnect on the same name took over.
var (
	errGapped   = errors.New("retention deleted events this subscription had not acked: reconnect to get the gap, then resync")
	errReplaced = errors.New("replaced by a newer stream on this subscription")
	errUntagged = errors.New("untagged events outlived the tag grace window: reconnect to get the gap, then resync")
)

// errExpired ends a stream at its token's exp, so the client reconnects with
// a fresh one (ADR-0066 §1: deactivating an account takes effect within one
// token lifetime).
var errExpired = errors.New("token expired")

// auth signs the caller in: an authentik token names its row by username, a
// service account token by the row's sa. Every refusal is counted by its key.
func (s *Server) auth(h http.Header) (Client, auth.Identity, error) {
	tok, ok := strings.CutPrefix(h.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		metrics.AuthRefused(string(keyBearer))
		return Client{}, auth.Identity{}, keyed(connect.CodeUnauthenticated, keyBearer, errors.New("bearer token required"))
	}
	id, err := s.tokens.Verify(tok)
	if err != nil {
		metrics.AuthRefused(string(tokenKey(err)))
		return Client{}, auth.Identity{}, keyed(connect.CodeUnauthenticated, tokenKey(err), err)
	}
	name := id.Subject
	if id.ServiceAccount != "" {
		sa := id.Namespace + ":" + id.ServiceAccount
		if name, ok = s.bySA[sa]; !ok {
			metrics.AuthRefused(string(keyNotSAClient))
			return Client{}, auth.Identity{}, keyed(connect.CodeUnauthenticated, keyNotSAClient, fmt.Errorf("service account %s is not a bridge client", sa))
		}
	}
	c, ok := s.clients[name]
	if !ok {
		metrics.AuthRefused(string(keyNotClient))
		return Client{}, auth.Identity{}, keyed(connect.CodeUnauthenticated, keyNotClient, fmt.Errorf("%s is not a bridge client", name))
	}
	return c, id, nil
}

// owns: a client subscribes as itself or under "<name>/...".
func (s *Server) owns(h http.Header, sub string) (Client, time.Time, error) {
	c, id, err := s.auth(h)
	if err != nil {
		return c, id.Expiry, err
	}
	if len(c.Subscribe) == 0 || (sub != c.Name && !strings.HasPrefix(sub, c.Name+"/")) {
		return c, id.Expiry, keyed(connect.CodePermissionDenied, keyNotOwned, fmt.Errorf("%s may not use subscription %q", c.Name, sub))
	}
	return c, id.Expiry, nil
}

// MinStreamLife: a token with less left cannot open a stream, which would
// end at once and loop the client. Under golang.org/x/oauth2's 10 s refresh
// delta, so a client reconnecting with its cached token is not refused.
var MinStreamLife = 5 * time.Second

// untilExpiry bounds a stream by its token: it ends at exp. An event in
// flight then is redelivered on the next stream, as after any disconnect.
func untilExpiry(ctx context.Context, exp time.Time) (context.Context, context.CancelFunc, error) {
	if exp.Before(time.Now().Add(MinStreamLife)) {
		return nil, nil, keyed(connect.CodeUnauthenticated, keyNearExpiry, errors.New("token too close to expiry to open a stream"))
	}
	ctx, cancel := context.WithDeadlineCause(ctx, exp, errExpired)
	return ctx, cancel, nil
}

// ended: why the bridge stopped the stream, as a status the client acts on
// (nil when the client went away).
func ended(ctx context.Context) error {
	switch cause := context.Cause(ctx); {
	case errors.Is(cause, errExpired):
		return keyed(connect.CodeUnauthenticated, keyExpired, errExpired)
	case errors.Is(cause, errGapped):
		return keyed(connect.CodeAborted, keyGapped, cause)
	}
	return nil // the client went away, or a newer stream took over (it must not reconnect)
}

// unavailable is a store error on a bounded stream: Unauthenticated when the
// token's deadline caused it, so the client refreshes instead of retrying.
func unavailable(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ended(ctx) // the bridge or the client ended the stream; not an outage
	}
	return sourced(connect.CodeUnavailable, keyStore, sourceStore, err)
}

func (s *Server) Publish(ctx context.Context, req *connect.Request[bridgev1.PublishRequest]) (*connect.Response[bridgev1.PublishResponse], error) {
	c, id, err := s.auth(req.Header())
	if err != nil {
		return nil, err
	}
	p := req.Msg.GetEvent()
	if p.GetId() == "" || p.GetType() == "" || p.GetSubject() == "" {
		return nil, keyed(connect.CodeInvalidArgument, keyFields, errors.New("id, type and subject are required"))
	}
	if !slices.ContainsFunc(c.PublishTypes, func(pre string) bool { return strings.HasPrefix(p.GetType(), pre) }) {
		return nil, keyed(connect.CodePermissionDenied, keyType, fmt.Errorf("%s may not publish %s", c.Name, p.GetType()))
	}
	if !slices.ContainsFunc(c.PublishSubjects, func(pre string) bool { return strings.HasPrefix(p.GetSubject(), pre) }) {
		return nil, keyed(connect.CodePermissionDenied, keySubject, fmt.Errorf("%s may not publish on subject %s", c.Name, p.GetSubject()))
	}
	// Negative hops would undercut the +1 stamp below; MaxInt32 would overflow it.
	// ponytail: an unprivileged client's hops is still its own claim (it can
	// send 0); derive it from the causation_id event's stored hops if an app
	// ever drives a loop.
	if p.GetHops() < 0 || p.GetHops() == math.MaxInt32 {
		return nil, keyed(connect.CodeInvalidArgument, keyHops, errors.New("hops out of range"))
	}
	data := p.GetData()
	if len(data) == 0 {
		data = []byte("null")
	}
	if !json.Valid(data) {
		return nil, keyed(connect.CodeInvalidArgument, keyData, errors.New("data must be JSON"))
	}
	e := event.Event{
		ID: p.GetId(), Source: "client/" + c.Name, Type: p.GetType(), Subject: p.GetSubject(),
		Time: time.Now(), Data: data,
		Actor: p.GetActor(), ActorLogin: p.GetActorLogin(), ActorTrusted: p.GetActorTrusted(),
		Owner: p.GetOwner(),
		Hops:  int(p.GetHops()), CausationID: p.GetCausationId(),
		Producer: event.Producer("client", c.Name),
	}
	if id.Pod != "" {
		e.Producer = event.PodProducer(c.Name, id.Namespace, id.ServiceAccount, id.Pod)
	}
	if p.GetTime() != nil {
		e.Time = p.GetTime().AsTime()
	}
	if c.Privileged {
		if !validActor(e.Actor) {
			return nil, keyed(connect.CodeInvalidArgument, keyActor, fmt.Errorf("unknown actor %q", e.Actor))
		}
	} else {
		// The client vouches only for itself: its own kind, neither trust
		// fact, one hop further than whatever it claims caused this.
		e.Actor, e.ActorLogin, e.ActorTrusted, e.Owner = c.Kind, c.Name, false, ""
		e.Hops++
	}
	inserted, err := s.st.Insert(ctx, e)
	if store.Invalid(err) {
		return nil, sourced(connect.CodeInvalidArgument, keyRefused, sourceStore, err) // retrying cannot help
	}
	if err != nil {
		return nil, sourced(connect.CodeUnavailable, keyStore, sourceStore, err)
	}
	metrics.Event(c.Name, e.Type)
	return connect.NewResponse(&bridgev1.PublishResponse{Duplicate: !inserted}), nil
}

func (s *Server) Subscribe(ctx context.Context, req *connect.Request[bridgev1.SubscribeRequest], out *connect.ServerStream[bridgev1.SubscribeResponse]) error {
	name := req.Msg.GetName()
	c, exp, err := s.owns(req.Header(), name)
	if err != nil {
		return err
	}
	if !c.mayRead(req.Msg.GetTypes(), req.Msg.GetSubjects()) {
		return keyed(connect.CodePermissionDenied, keyFilter, fmt.Errorf("%s may not read that filter", c.Name))
	}
	res := req.Msg.GetResolutions()
	if len(res) > 0 && len(req.Msg.GetSystems()) == 0 {
		return keyed(connect.CodeInvalidArgument, keyResolution, errors.New("resolutions need systems"))
	}
	for _, r := range res {
		if !slices.Contains(optIn, r) {
			return keyed(connect.CodeInvalidArgument, keyResolution, fmt.Errorf("resolution %q: want one of %v", r, optIn))
		}
	}
	ctx, cancel, err := untilExpiry(ctx, exp)
	if err != nil {
		return err
	}
	defer cancel()

	// A deletion run that gaps this subscription between this read and the
	// registration below would miss this stream: after registering, the gap
	// version is read again and a change ends the stream, so it reconnects to
	// the new gap.
	// A System filter only narrows what the types and subjects admit.
	cursor, gap, readVer, err := s.st.Subscribe(ctx, name, store.Filter{Types: req.Msg.GetTypes(), Subjects: req.Msg.GetSubjects(),
		Systems: req.Msg.GetSystems(), Resolutions: res})
	if err != nil {
		return unavailable(ctx, err)
	}

	ctx, stop := context.WithCancelCause(ctx)
	me := &stream{cancel: stop, done: make(chan outcome, 1)}
	s.mu.Lock()
	if old := s.live[name]; old != nil {
		old.cancel(errReplaced) // a reconnect replaces a stream that may be half-dead
	}
	s.live[name] = me
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.live[name] == me {
			delete(s.live, name)
		}
		s.mu.Unlock()
		stop(nil)
	}()
	if v, err := s.st.GapVersion(ctx, name); err != nil {
		return unavailable(ctx, err)
	} else if v != readVer {
		return keyed(connect.CodeAborted, keyGapped, errGapped) // gapped in between: reconnect to it
	}

	// Send headers now: the client's call returns once the subscription is
	// registered, so a Publish made after it is never missed.
	if err := out.Send(nil); err != nil {
		return err
	}
	if gap != nil {
		// Recorded before the send, so a ConfirmGap racing right behind it is accepted.
		s.mu.Lock()
		s.sentGap[name] = gap.Version
		s.mu.Unlock()
		if err := out.Send(&bridgev1.SubscribeResponse{Gap: &bridgev1.Gap{FromSeq: gap.From, ToSeq: gap.To, Version: gap.Version}}); err != nil {
			return err
		}
	}

	for {
		wake := s.st.Wake()
		ds, err := s.st.Match(ctx, name, cursor, 1)
		if ctx.Err() != nil {
			return ended(ctx)
		}
		if err != nil {
			return unavailable(ctx, err)
		}
		if len(ds) == 0 {
			select {
			case <-ctx.Done():
				return ended(ctx)
			case <-wake:
			case <-time.After(PollEvery):
			}
			continue
		}
		d := ds[0]
		if d.Untagged {
			// Head of line: no later event goes before this one's tag.
			if wait := time.Until(d.IngestedAt.Add(TagGrace)); wait > 0 {
				select {
				case <-ctx.Done():
					return ended(ctx)
				case <-wake: // a Tag nudges too
				case <-time.After(min(wait, PollEvery)):
				}
				continue
			}
			gapped, err := s.st.GapUntagged(ctx, name, d.Seq, TagGrace)
			if err != nil {
				return unavailable(ctx, err)
			}
			if gapped {
				return keyed(connect.CodeAborted, keyGapped, errUntagged) // reconnect for the gap, as after retention
			}
			continue // tagged meanwhile
		}
		if d.Parked {
			if err := s.st.DeadLetter(ctx, name, d.Event, "subject parked"); err != nil {
				return unavailable(ctx, err)
			}
			cursor = d.Seq
			continue
		}
		s.mu.Lock()
		me.inflight = d.Event
		s.mu.Unlock()
		if err := out.Send(&bridgev1.SubscribeResponse{Event: toProto(d.Event, false), Tags: tagsProto(d.Tags)}); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ended(ctx)
		case o := <-me.done:
			if o.advanced {
				cursor = d.Seq
			}
			select {
			case <-ctx.Done():
				return ended(ctx)
			case <-time.After(o.delay):
			}
		}
	}
}

// Drop ends the live streams of subscriptions a deletion run gapped: they
// reconnect, reload the cursor and get the gap first.
func (s *Server) Drop(names []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range names {
		if st := s.live[n]; st != nil {
			st.cancel(errGapped)
		}
	}
}

// Prune runs one deletion of what was ingested before cutoff, then ends the
// streams that lost events, so they reconnect to their gap. A stream that was
// only moved keeps going: its in-memory cursor is merely behind, Match skips
// the deleted rows and Ack never moves the stored cursor back.
func (s *Server) Prune(ctx context.Context, cutoff time.Time) (store.Pruned, error) {
	p, err := s.st.Prune(ctx, cutoff)
	if err == nil {
		s.Drop(p.Gapped)
	}
	return p, err
}

// claim takes the in-flight event off subscription sub's live stream, so
// exactly one Ack or Nack settles it.
func (s *Server) claim(sub string, seq int64) (*stream, event.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.live[sub]
	if st == nil || seq == 0 || st.inflight.Seq != seq {
		return nil, event.Event{}, keyed(connect.CodeFailedPrecondition, keyNotInFlight, fmt.Errorf("event %d is not in flight on %q", seq, sub))
	}
	e := st.inflight
	st.inflight = event.Event{}
	return st, e, nil
}

func (s *Server) Ack(ctx context.Context, req *connect.Request[bridgev1.AckRequest]) (*connect.Response[bridgev1.AckResponse], error) {
	sub, seq := req.Msg.GetSubscription(), req.Msg.GetSeq()
	if _, _, err := s.owns(req.Header(), sub); err != nil {
		return nil, err
	}
	st, _, err := s.claim(sub, seq)
	if err != nil {
		return nil, err
	}
	if err := s.st.Ack(ctx, sub, seq); err != nil {
		st.done <- outcome{} // redeliver; subscribers are idempotent on (source, id)
		return nil, sourced(connect.CodeUnavailable, keyStore, sourceStore, err)
	}
	st.done <- outcome{advanced: true}
	return connect.NewResponse(&bridgev1.AckResponse{}), nil
}

// ConfirmGap clears a gap the subscriber resynced from. Only a version a
// stream has sent may be confirmed, so a confirmation cannot run ahead of the
// gap message (it may come after that stream ended: a resync can outlast a
// token). Confirming twice is fine; an older version is FailedPrecondition (a
// later run widened it: reconnect for the new one).
func (s *Server) ConfirmGap(ctx context.Context, req *connect.Request[bridgev1.ConfirmGapRequest]) (*connect.Response[bridgev1.ConfirmGapResponse], error) {
	sub, v := req.Msg.GetSubscription(), req.Msg.GetVersion()
	if _, _, err := s.owns(req.Header(), sub); err != nil {
		return nil, err
	}
	if v <= 0 {
		return nil, keyed(connect.CodeInvalidArgument, keyGapVersion, errors.New("version must be positive"))
	}
	s.mu.Lock()
	sent := s.sentGap[sub] == v
	s.mu.Unlock()
	if !sent {
		return nil, keyed(connect.CodeFailedPrecondition, keyGapUnsent, fmt.Errorf("gap version %d was never sent on %q", v, sub))
	}
	current, err := s.st.ClearGap(ctx, sub, v)
	if err != nil {
		return nil, sourced(connect.CodeUnavailable, keyStore, sourceStore, err)
	}
	if !current {
		return nil, keyed(connect.CodeFailedPrecondition, keyGapStale, fmt.Errorf("gap version %d of %q is not current: reconnect", v, sub))
	}
	return connect.NewResponse(&bridgev1.ConfirmGapResponse{}), nil
}

// ponytail: only Nacks count as failures. A subscriber that crashes on an
// event without Nacking gets it redelivered forever; count stream drops with
// an event in flight if that shows up.
func (s *Server) Nack(ctx context.Context, req *connect.Request[bridgev1.NackRequest]) (*connect.Response[bridgev1.NackResponse], error) {
	sub, seq := req.Msg.GetSubscription(), req.Msg.GetSeq()
	if _, _, err := s.owns(req.Header(), sub); err != nil {
		return nil, err
	}
	st, e, err := s.claim(sub, seq)
	if err != nil {
		return nil, err
	}
	n, err := s.st.Fail(ctx, sub)
	if err != nil {
		st.done <- outcome{delay: RetryBase}
		return nil, sourced(connect.CodeUnavailable, keyStore, sourceStore, err)
	}
	if n < MaxAttempts {
		st.done <- outcome{delay: RetryBase << (n - 1)}
		return connect.NewResponse(&bridgev1.NackResponse{}), nil
	}
	// The reason is client text bound for a Postgres text column: a NUL would
	// fail DeadLetter on every retry and wedge the subscription head-of-line.
	reason := strings.ReplaceAll(req.Msg.GetReason(), "\x00", "")
	if len(reason) > 1024 {
		reason = strings.ToValidUTF8(reason[:1024], "") // drop a rune cut in half
	}
	if reason == "" {
		reason = "nacked"
	}
	if err := s.st.DeadLetter(ctx, sub, e, fmt.Sprintf("%d attempts: %s", n, reason)); err != nil {
		st.done <- outcome{delay: RetryBase}
		return nil, sourced(connect.CodeUnavailable, keyStore, sourceStore, err)
	}
	st.done <- outcome{advanced: true}
	return connect.NewResponse(&bridgev1.NackResponse{}), nil
}

func (s *Server) Replay(ctx context.Context, req *connect.Request[bridgev1.ReplayRequest], out *connect.ServerStream[bridgev1.ReplayResponse]) error {
	sub := req.Msg.GetSubscription()
	c, exp, err := s.owns(req.Header(), sub)
	if err != nil {
		return err
	}
	ctx, cancel, err := untilExpiry(ctx, exp)
	if err != nil {
		return err
	}
	defer cancel()
	// Replay reads with the filter stored by Subscribe: re-check it, so a
	// client that lost a right cannot read history with it.
	types, subjects, found, err := s.st.Filter(ctx, sub)
	if err != nil {
		return unavailable(ctx, err)
	}
	if !found {
		return keyed(connect.CodeNotFound, keyNoSub, fmt.Errorf("no subscription %q", sub))
	}
	if !c.mayRead(types, subjects) {
		return keyed(connect.CodePermissionDenied, keyFilterRevoked, fmt.Errorf("%s may no longer read %q's filter", c.Name, sub))
	}
	head, err := s.st.Head(ctx)
	if err != nil {
		return unavailable(ctx, err)
	}
	through, err := s.st.DeletedThrough(ctx)
	if err != nil {
		return unavailable(ctx, err)
	}
	if from := max(req.Msg.GetFromSeq(), 1); from <= through {
		if err := out.Send(&bridgev1.ReplayResponse{Gap: &bridgev1.Gap{FromSeq: from, ToSeq: through}}); err != nil {
			return err
		}
	}
	// A deletion run can commit mid-replay: each page re-reads the watermark
	// and announces what it removed ahead of the replay.
	gapped := through
	for after := max(req.Msg.GetFromSeq()-1, 0); after < head; {
		ds, err := s.st.Match(ctx, sub, after, 100)
		if err != nil {
			return unavailable(ctx, err)
		}
		now, err := s.st.DeletedThrough(ctx)
		if err != nil {
			return unavailable(ctx, err)
		}
		if now > gapped && now > after {
			if err := out.Send(&bridgev1.ReplayResponse{Gap: &bridgev1.Gap{FromSeq: max(after+1, gapped+1), ToSeq: now}}); err != nil {
				return err
			}
			gapped = now
		}
		if len(ds) == 0 {
			return nil
		}
		for _, d := range ds {
			if d.Seq > head {
				return nil
			}
			if !d.Untagged { // not a match (yet): Replay never waits
				if err := out.Send(&bridgev1.ReplayResponse{Event: toProto(d.Event, true), Tags: tagsProto(d.Tags)}); err != nil {
					return err
				}
			}
			after = d.Seq
		}
	}
	return nil
}

// Tag stores the tags as the client's, all or none. A seq that holds no event
// (retention deleted it) is NotFound, and nothing is stored.
// ponytail: a tagger may tag any seq, read or not; check its subscribe rules
// if a second tagger appears.
func (s *Server) Tag(ctx context.Context, req *connect.Request[bridgev1.TagRequest]) (*connect.Response[bridgev1.TagResponse], error) {
	c, _, err := s.auth(req.Header())
	if err != nil {
		return nil, err
	}
	if !c.Tag {
		return nil, keyed(connect.CodePermissionDenied, keyTagDenied, fmt.Errorf("%s may not tag", c.Name))
	}
	if n := len(req.Msg.GetTags()); n == 0 || n > maxTags {
		return nil, keyed(connect.CodeInvalidArgument, keyTagInvalid, fmt.Errorf("%d tags: want 1 to %d", n, maxTags))
	}
	tags := make([]store.Tag, 0, len(req.Msg.GetTags()))
	for _, t := range req.Msg.GetTags() {
		if len(t.GetSystem()) > maxTagField || len(t.GetRegistryVersion()) > maxTagField {
			return nil, keyed(connect.CodeInvalidArgument, keyTagInvalid, fmt.Errorf("seq %d: system or registry_version over %d bytes", t.GetSeq(), maxTagField))
		}
		tags = append(tags, store.Tag{Seq: t.GetSeq(), System: t.GetSystem(), Resolution: t.GetResolution(), RegistryVersion: t.GetRegistryVersion()})
	}
	switch err := s.st.Tag(ctx, c.Name, tags); {
	case errors.Is(err, store.ErrNoEvent):
		return nil, sourced(connect.CodeNotFound, keyTagNoEvent, sourceStore, err)
	case store.Invalid(err):
		return nil, sourced(connect.CodeInvalidArgument, keyTagInvalid, sourceStore, err) // the schema's checks: retrying cannot help
	case err != nil:
		return nil, sourced(connect.CodeUnavailable, keyStore, sourceStore, err)
	}
	metrics.TagsWritten.Add(float64(len(tags)))
	return connect.NewResponse(&bridgev1.TagResponse{}), nil
}

func tagsProto(tags []store.Tag) []*bridgev1.EventTag {
	out := make([]*bridgev1.EventTag, 0, len(tags))
	for _, t := range tags {
		out = append(out, &bridgev1.EventTag{Seq: t.Seq, System: t.System, Resolution: t.Resolution, RegistryVersion: t.RegistryVersion})
	}
	return out
}

func toProto(e event.Event, replayed bool) *bridgev1.CloudEvent {
	return &bridgev1.CloudEvent{
		Seq: e.Seq, Id: e.ID, Source: e.Source, Type: e.Type, Subject: e.Subject,
		Time: timestamppb.New(e.Time), Data: e.Data, Actor: e.Actor, ActorLogin: e.ActorLogin,
		ActorTrusted: e.ActorTrusted, ThreadOwned: e.ThreadOwned, Owner: e.Owner, Hops: int32(e.Hops), CausationId: e.CausationID, //nolint:gosec // G115: Publish rejects hops outside int32
		Replayed: replayed, Flags: flags(e), Producer: e.Producer,
	}
}

// flags are computed at delivery against the contract as it is now, so blessing
// a type unflags its backlog. With no contract loaded nothing is flagged.
func flags(e event.Event) []string { return contract.Flags(e.Type) }

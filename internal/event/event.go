// Package event is the bus envelope: CloudEvents 1.0 attributes plus the
// extensions ADR-0060 defines. The proto form (for the gRPC API) maps 1:1.
package event

import (
	"encoding/json"
	"time"
)

// Actor kinds. Trust is decided separately: a human can be untrusted.
const (
	ActorHuman   = "human"
	ActorBot     = "bot"
	ActorAgent   = "agent"
	ActorMachine = "machine"
)

type Event struct {
	Seq int64 // log position (events.id); assigned by the store, zero before insert

	// CloudEvents required attributes.
	ID     string // ce_id: unique per Source (X-GitHub-Delivery for GitHub)
	Source string // e.g. "github.com/MohammadBnei/editable-blog"
	Type   string // e.g. "dev.bnei.github.pull_request.opened"
	// Subject is the thread key, e.g. "github/MohammadBnei/editable-blog/pr/42".
	Subject string
	Time    time.Time
	Data    json.RawMessage

	// Extensions.
	Actor      string // ActorHuman | ActorBot | ActorAgent | ActorMachine
	ActorLogin string // who caused it (GitHub login, empty for machine sources)
	// ActorTrusted: the actor is a trusted login (T0). ThreadOwned: the
	// subject's author is a trusted login or a fleet agent, and a PR's head is
	// in the same repo (agent-fleet ADR-0082 §12).
	ActorTrusted bool
	ThreadOwned  bool
	Owner        string // routed definition; set by the dispatcher, empty at ingest
	Hops         int
	CausationID  string
	Replayed     bool

	// Producer is the raw ingest path, stored beside the event (never in it):
	// {"kind":"client","name":...} or {"kind":"route","name":...}; a client
	// signed in with a service account token adds "ns", "sa" and "pod".
	Producer json.RawMessage
}

// Producer builds the raw producer record for kind "client" or "route".
func Producer(kind, name string) json.RawMessage {
	return marshalStrings(map[string]string{"kind": kind, "name": name})
}

// PodProducer is a client's producer record with the pod its token was bound to.
func PodProducer(name, ns, sa, pod string) json.RawMessage {
	return marshalStrings(map[string]string{"kind": "client", "name": name, "ns": ns, "sa": sa, "pod": pod})
}

// marshalStrings encodes a string map; json.Marshal cannot fail on one.
func marshalStrings(m map[string]string) json.RawMessage {
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return b
}

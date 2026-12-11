package deploy

import "errors"

// Not every non-nil error is a failure.
//
// ckpctl's failure path is built for a step dying mid-run: it prints a FAILURE
// SUMMARY with the transcript path and manual-recovery advice, because at that
// point the cluster is half-changed and the operator needs to know where it
// stopped. That framing is right for "kubeadm upgrade apply died on master-2".
//
// It is actively misleading for "you asked to upgrade to the version you are
// already running". Nothing was attempted, nothing is half-done, and there is
// no transcript worth reading — but the operator still got a wall of failure
// text ending in a raw wrapped error (NGCO-405, reported by QA).
//
// So refusals are typed, and the CLI prints them as what they are.

// NothingToDo means the cluster is ALREADY in the requested state. This is not
// an error: the command is idempotent, and asking for a state you are already
// in has succeeded by any useful definition.
type NothingToDo struct {
	Msg  string // what is already true, e.g. "cluster is already running v1.35.1"
	Hint string // optional next step, e.g. how to go the other way
}

func (e *NothingToDo) Error() string {
	if e.Hint != "" {
		return e.Msg + " (" + e.Hint + ")"
	}
	return e.Msg
}

// Refusal means the REQUEST cannot be carried out — an unsupported hop, a
// selector matching nothing, an artifact that was never published. The cluster
// is untouched. This IS an error (the operator did not get what they asked
// for), but it is a clean refusal, not a failure mid-roll: there is nothing to
// recover and no transcript to read.
type Refusal struct {
	Msg  string // what cannot be done, in plain words
	Hint string // what to do about it
}

func (e *Refusal) Error() string {
	if e.Hint != "" {
		return e.Msg + " — " + e.Hint
	}
	return e.Msg
}

// AsNothingToDo reports whether err is (or wraps) a NothingToDo.
//
// errors.As rather than a type assertion: the phase loop wraps every phase
// error as "phase %s failed: %w", so by the time the CLI sees it the refusal is
// several layers down. The wrapping is worth keeping for the run log — it says
// which phase — but the operator should be shown the refusal, not the chain.
func AsNothingToDo(err error) (*NothingToDo, bool) {
	var e *NothingToDo
	ok := errors.As(err, &e)
	return e, ok
}

// AsRefusal reports whether err is (or wraps) a Refusal.
func AsRefusal(err error) (*Refusal, bool) {
	var e *Refusal
	ok := errors.As(err, &e)
	return e, ok
}

// IsClean reports whether err is a refusal of either kind — i.e. the cluster
// was not modified, so the FAILURE SUMMARY and its recovery advice would be
// noise rather than help.
func IsClean(err error) bool {
	if _, ok := AsNothingToDo(err); ok {
		return true
	}
	_, ok := AsRefusal(err)
	return ok
}

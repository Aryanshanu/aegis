package models

import (
	"encoding/json"
	"errors"
)

// CommandRule is one entry of an agent's allowed_commands: a command its shell-like
// and code tools may run, and optionally the argument vectors it may run with.
//
// In JSON a rule is either a bare string, "ls" (any arguments), or an object,
// {"command": "git", "args": ["status", "log --oneline ..."]}. With args present the
// command's argument vector must match one of the patterns (internal/policy/allowlist.go);
// an empty args list lets the command run with no arguments only if it holds "".
type CommandRule struct {
	Command string   `json:"command"`
	Args    []string `json:"args"` // nil: any arguments
}

// UnmarshalJSON accepts the string shorthand as well as the object form.
func (r *CommandRule) UnmarshalJSON(b []byte) error {
	var name string
	if err := json.Unmarshal(b, &name); err == nil {
		*r = CommandRule{Command: name}
		return nil
	}
	var obj struct {
		Command string    `json:"command"`
		Args    *[]string `json:"args"`
	}
	if err := json.Unmarshal(b, &obj); err != nil {
		return errors.New("allowed_commands entries must be a string or {\"command\": ..., \"args\": [...]}")
	}
	*r = CommandRule{Command: obj.Command}
	if obj.Args != nil {
		r.Args = append([]string{}, *obj.Args...)
	}
	return nil
}

// MarshalJSON writes a rule without argument constraints as a bare string, so a
// token round-trips to the same claims and "args": null never appears.
func (r CommandRule) MarshalJSON() ([]byte, error) {
	if r.Args == nil {
		return json.Marshal(r.Command)
	}
	return json.Marshal(struct {
		Command string   `json:"command"`
		Args    []string `json:"args"`
	}{r.Command, r.Args})
}

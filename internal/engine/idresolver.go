package engine

import (
	"os/user"
	"strconv"
	"sync"
)

// idResolver caches uid/gid -> name lookups. Resolution may fail inside a minimal
// container (incomplete /etc/passwd); callers must tolerate empty names.
type idResolver struct {
	mu     sync.Mutex
	users  map[uint32]string
	groups map[uint32]string
}

func newIDResolver() *idResolver {
	return &idResolver{
		users:  make(map[uint32]string),
		groups: make(map[uint32]string),
	}
}

func (r *idResolver) user(uid uint32) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if name, ok := r.users[uid]; ok {
		return name
	}
	name := ""
	if u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10)); err == nil {
		name = u.Username
	}
	r.users[uid] = name
	return name
}

func (r *idResolver) group(gid uint32) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if name, ok := r.groups[gid]; ok {
		return name
	}
	name := ""
	if g, err := user.LookupGroupId(strconv.FormatUint(uint64(gid), 10)); err == nil {
		name = g.Name
	}
	r.groups[gid] = name
	return name
}

// expectedUID resolves a policy owner value (numeric uid or username) to a uid.
func expectedUID(owner string) (uint32, bool) {
	if owner == "" {
		return 0, false
	}
	if n, err := strconv.ParseUint(owner, 10, 32); err == nil {
		return uint32(n), true
	}
	if u, err := user.Lookup(owner); err == nil {
		if n, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
			return uint32(n), true
		}
	}
	return 0, false
}

// expectedGID resolves a policy group value (numeric gid or group name) to a gid.
func expectedGID(group string) (uint32, bool) {
	if group == "" {
		return 0, false
	}
	if n, err := strconv.ParseUint(group, 10, 32); err == nil {
		return uint32(n), true
	}
	if g, err := user.LookupGroup(group); err == nil {
		if n, err := strconv.ParseUint(g.Gid, 10, 32); err == nil {
			return uint32(n), true
		}
	}
	return 0, false
}

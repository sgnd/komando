package cli

import (
	"cmp"
	"maps"

	"github.com/sgnd/komando/internal/store"
)

// connAddAskFirst asks conn add's questions outside the store's lock,
// about a copy of cn made as the step makes it (secureConnURL), so the step
// asks the same questions and finds them answered; cn is not changed.
func connAddAskFirst(cl *call, name string, force bool, cn *store.Conn) error {
	return askFirst(cl, func(s *store.State) error {
		if err := checkNewName(cl, s, "conn", name, force); err != nil {
			return err
		}
		old := s.Conns[name]
		if err := guardLostMasking(cl, old, cn); err != nil {
			return err
		}
		c := *cn
		c.Labels, c.Options = maps.Clone(cn.Labels), maps.Clone(cn.Options)
		if err := secureConnURL(&c, &connResult{}); err != nil {
			return err
		}
		return guardConnSends(cl, old, &c)
	})
}

// connAddSave asks conn add's questions outside the store's lock, then
// saves cn under it, checking again (the step finds the answers given).
// replaced says whether a conn of that name was there, kept whether it was
// protected (cn keeps the mark).
func connAddSave(cl *call, name string, force bool, cn *store.Conn, res *connResult) (replaced, kept bool, err error) {
	if err := connAddAskFirst(cl, name, force, cn); err != nil {
		return false, false, err
	}
	err = storeUpdate(cl, func(s *store.State) error {
		if err := checkNewName(cl, s, "conn", name, force); err != nil {
			return err
		}
		old := s.Conns[name]
		replaced = old != nil
		if err := cmp.Or(checkConn(s, cn), guardLostMasking(cl, old, cn)); err != nil {
			return err
		}
		if err := guardConnFile(cl, cn); err != nil {
			return err
		}
		if err := secureConnURL(cn, res); err != nil {
			return err
		}
		if err := guardConnSends(cl, old, cn); err != nil {
			return err
		}
		if twin := protectedTwinConn(s, cn); twin != "" && !cn.Protected {
			cn.Protected = true
			res.Warnings = append(res.Warnings, sameTwinWarning(cn.Kind+" resource", name, twin))
		}
		kept = old != nil && old.Protected
		if kept {
			cn.Protected = true // a replace keeps the protected mark
		}
		s.Conns[name] = cn
		return nil
	})
	return replaced, kept, err
}

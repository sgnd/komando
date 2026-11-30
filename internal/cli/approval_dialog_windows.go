package cli

import "os"

// holdWindowFile closes f at once, as before: kdialog runs on Linux and
// BSD only, and on Windows no other handle may write the file
// (rundir.Create), which goes with its handle.
func holdWindowFile(f *os.File, _ string) (show string, extra []*os.File, check func() error, done func(), err error) {
	if err := f.Close(); err != nil {
		return "", nil, nil, nil, err
	}
	return f.Name(), nil, func() error { return nil }, func() {}, nil
}

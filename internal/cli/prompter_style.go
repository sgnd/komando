package cli

import "github.com/sgnd/komando/internal/store"

// The prompt_style setting (C162, design note 2026-11-25, sections 2.4 and
// 4.1): how komando asks a person. auto lets the keyboard screen open
// where the terminal can carry it; lines keeps the questions komando asks
// one line at a time, which a screen reader reads in order.

// promptStyles is what the prompt_style setting takes.
var promptStyles = []string{"auto", "lines"}

// screenStyleOf reads the setting from the store. Tests stand in for it.
var screenStyleOf = func() (string, error) {
	st, err := store.Load()
	if err != nil {
		return "", err
	}
	return st.Settings.PromptStyle, nil
}

// screenWantsLines says the screen must not open: the person asked for
// lines, or the setting cannot be read (a locked or damaged store), or it
// holds a value nobody can set. Only auto, or no value from before the
// setting existed, lets the screen open (Audit I-3: never on a guess).
func screenWantsLines(*call) bool {
	style, err := screenStyleOf()
	return err != nil || style != "" && style != "auto"
}

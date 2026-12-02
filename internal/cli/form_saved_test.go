package cli

import (
	"slices"
	"strings"
	"testing"

	"github.com/sgnd/komando/internal/store"
)

// formAnswer answers every question of sp that shows: the given answers
// first, every other one with formSample. Answers are given in the
// order of the questions, so a later question sees the earlier answers.
func formAnswer(st *store.State, sp formSpec, given formAnswers) formAnswers {
	a := formAnswers{}
	for _, q := range sp.qs {
		if v, ok := given[q.key]; ok {
			a[q.key] = v
			continue
		}
		if q.visible(st, a) {
			a[q.key] = formSample(st, q, a)
		}
	}
	return a
}

// rowValues are the values of q's rows with these answers.
func rowValues(st *store.State, q formQ, a formAnswers) []string {
	var vs []string
	for _, r := range q.choices(st, a) {
		vs = append(vs, r.value)
	}
	return vs
}

// questionOf is the question of sp with key.
func questionOf(t *testing.T, sp formSpec, key string) formQ {
	t.Helper()
	for _, q := range sp.qs {
		if q.key == key {
			return q
		}
	}
	t.Fatalf("%s has no question %s", sp.title, key)
	return formQ{}
}

// A password saved before is a row of the login question of the ssh,
// WinRM, database and bucket add forms (F2 of the person end-to-end read):
// picked, the add gets --credential NAME, the flag a typed command uses,
// and never asks for a password.
func TestFormOffersASavedPassword(t *testing.T) {
	invHome(t)
	saveSecrets(t, "web1-pass")
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		sp       formSpec
		key      string
		given    formAnswers
		wantWord string // the add's first words
	}{
		{serverSSHForm(tcl), "login", formAnswers{"user": "root"}, "host ssh add"},
		{serverWinRMForm(tcl), "password", formAnswers{"user": "Administrator"}, "host winrm add"},
		{sqlForm("postgres", "PostgreSQL", "5432"), "password", formAnswers{"user": "app"}, "database postgres add"},
		{s3Form(tcl), "password", formAnswers{"provider": "aws", "login": "key", "keyid": "AKIAIOSFODNN7EXAMPLE"}, "storage s3 add"},
	} {
		t.Run(c.wantWord, func(t *testing.T) {
			a := formAnswer(st, c.sp, c.given)
			q := questionOf(t, c.sp, c.key)
			if !q.visible(st, a) || !slices.Contains(rowValues(st, q, a), formSavedPrefix+"web1-pass") {
				t.Fatalf("%s: no row for the saved password web1-pass: %v", c.sp.title, rowValues(st, q, a))
			}
			c.given[c.key] = formSavedPrefix + "web1-pass"
			lines := formBuild(st, c.sp, formAnswer(st, c.sp, c.given))
			add := strings.Join(lines[0], " ")
			if !strings.HasPrefix(add, c.wantWord) || !strings.Contains(add, "--credential web1-pass") || strings.Contains(add, "--ask-password") {
				t.Errorf("%s: `komando %s`", c.sp.title, add)
			}
		})
	}
}

// A saved password keeps the user it logs in as: a form offers it to an
// entry with the same user, never to one with another user, which the
// store would refuse with CREDENTIAL_IN_USE (the cache case of F2).
func TestFormOffersOnlyASavedPasswordThatFits(t *testing.T) {
	invHome(t)
	saveSecrets(t, "app-db-pass")
	mustRun(t, "database", "postgres", "add", "app-db", "postgres://app@127.0.0.1:5432/app", "--credential", "app-db-pass")
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if n := savedNames(formSavedPasswords(st, "")); slices.Contains(n, "app-db-pass") {
		t.Errorf("offered to an entry with no user, which would change app-db's user: %v", n)
	}
	if n := savedNames(formSavedPasswords(st, "app")); !slices.Contains(n, "app-db-pass") {
		t.Errorf("not offered to an entry that logs in as app too: %v", n)
	}
	redis := redisForm(tcl)
	a := formAnswer(st, redis, formAnswers{})
	if vs := rowValues(st, questionOf(t, redis, "password"), a); slices.Contains(vs, "secret") {
		t.Errorf("the cache form offers a saved password although none fits: %v", vs)
	}
	if rows := cacheSavedRows(st, a); len(rows) != 0 {
		t.Errorf("the cache form lists %v", rows)
	}
	// the store's own rule, which the form now keeps away from: a typed
	// line that shares it with another user is still refused, and one with
	// the same user goes through
	if _, e := invRun(t, "cache", "redis", "add", "cache1", "redis://127.0.0.1:6379", "--credential", "app-db-pass"); e == nil || e.Code != "CREDENTIAL_IN_USE" {
		t.Errorf("a cache with no user took app-db's password: %+v", e)
	}
	mustRun(t, "database", "postgres", "add", "app-db2", "postgres://app@127.0.0.1:5433/app", "--credential", "app-db-pass")
}

func savedNames(ps []savedPassword) []string {
	var n []string
	for _, p := range ps {
		n = append(n, p.name)
	}
	return n
}

// The WinRM add form always asks where the password comes from, as the
// ssh form always asks how it logs in: with nothing saved too.
func TestWinRMFormAlwaysAsksThePassword(t *testing.T) {
	invHome(t)
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	sp := serverWinRMForm(tcl)
	if q := questionOf(t, sp, "password"); !q.visible(st, formAnswers{}) {
		t.Error("with nothing saved, the WinRM form does not ask where the password comes from")
	}
}
